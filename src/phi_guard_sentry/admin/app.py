"""The admin console: a password-protected web app for the privacy officer or IT person.

Security measures:

* Served over HTTPS (self-signed by default); refuses to listen on the network
  over plain HTTP unless explicitly told to.
* One admin password, stored as a salted scrypt hash.  After 5 wrong attempts
  from one address, that address waits 5 minutes.
* Sessions are random 256-bit tokens in an ``HttpOnly``, ``SameSite=Strict``
  cookie (``Secure`` over HTTPS) and expire after 8 hours.  Every change also
  needs a per-session CSRF token sent in a header.
* Strict Content-Security-Policy, no caching of API answers, no framing.
* Every admin action goes to a hash-chained audit log.
"""

from __future__ import annotations

import hmac
import secrets
import time
from dataclasses import dataclass
from importlib import resources
from typing import TYPE_CHECKING, Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, Field

from ..catalog import CATALOG_REVIEWED, CATEGORIES, SIGNAL_DOMAINS
from ..domains import DomainError, normalize_rule
from ..exports import FORMATS, export
from ..firewall import FIREWALL_FORMATS, FirewallInput, firewall_rules
from ..policy import Policy, PolicyError

if TYPE_CHECKING:
    from ..runtime import Sentry

__all__ = ["create_admin_app"]

SESSION_COOKIE = "sentry_session"
SESSION_SECONDS = 8 * 3600
MAX_FAILURES = 5
LOCKOUT_SECONDS = 300

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; "
    "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
)


@dataclass
class Session:
    csrf: str
    expires: float


class LoginBody(BaseModel):
    password: str = Field(max_length=500)


class DecisionBody(BaseModel):
    status: str
    scope: str = "global"
    note: str = Field(default="", max_length=300)


class FirewallBody(BaseModel):
    format: str
    sentry_ipv4: str
    sentry_ipv6: str | None = None
    lan: list[str]
    block_doh_ips: bool = True


def _summarise_change(old: Policy, new: Policy) -> str:
    parts: list[str] = []
    if old.mode != new.mode:
        parts.append(f"mode {old.mode} -> {new.mode}")
    for cid, act in new.categories.items():
        if old.categories.get(cid) != act:
            parts.append(f"{cid} {old.categories.get(cid)} -> {act}")
    for label, a, b in (("allow", old.allow, new.allow), ("block", old.block, new.block)):
        added, removed = sorted(set(b) - set(a)), sorted(set(a) - set(b))
        if added:
            parts.append(f"{label} +{','.join(added)}")
        if removed:
            parts.append(f"{label} -{','.join(removed)}")
    if [g.name for g in old.groups] != [g.name for g in new.groups] or old.groups != new.groups:
        parts.append("groups changed")
    if old.block_response != new.block_response:
        parts.append(f"block response -> {new.block_response}")
    if old.client_ids != new.client_ids:
        parts.append(f"device ids -> {new.client_ids}")
    if (old.message, old.approved_tools, old.organisation) != (new.message, new.approved_tools, new.organisation):
        parts.append("staff page text changed")
    return "; ".join(parts) or "no change"


def create_admin_app(sentry: Sentry, *, secure_cookies: bool = True) -> FastAPI:
    app = FastAPI(title="phi-guard Sentry admin", docs_url=None, redoc_url=None, openapi_url=None)
    sessions: dict[str, Session] = {}
    failures: dict[str, list[float]] = {}
    static = resources.files("phi_guard_sentry.admin") / "static"

    @app.middleware("http")
    async def headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        if secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    def require_session(request: Request) -> Session:
        token = request.cookies.get(SESSION_COOKIE, "")
        session = sessions.get(token)
        if session is None or session.expires < time.time():
            sessions.pop(token, None)
            raise HTTPException(401, "Please sign in.")
        if request.method not in ("GET", "HEAD") and not hmac.compare_digest(
            request.headers.get("X-CSRF-Token", ""), session.csrf
        ):
            raise HTTPException(403, "Missing or wrong CSRF token. Reload the page.")
        return session

    # -- pages -------------------------------------------------------------
    def _static(name: str, media: str) -> FileResponse:
        with resources.as_file(static / name) as path:
            return FileResponse(path, media_type=media)

    @app.get("/", include_in_schema=False)
    def index() -> FileResponse:
        return _static("index.html", "text/html")

    @app.get("/app.js", include_in_schema=False)
    def app_js() -> FileResponse:
        return _static("app.js", "text/javascript")

    @app.get("/app.css", include_in_schema=False)
    def app_css() -> FileResponse:
        return _static("app.css", "text/css")

    # -- sign in -----------------------------------------------------------
    @app.post("/api/login")
    def login(body: LoginBody, request: Request, response: Response) -> dict[str, Any]:
        ip = client_ip(request)
        now = time.time()
        recent = [t for t in failures.get(ip, []) if now - t < LOCKOUT_SECONDS]
        failures[ip] = recent
        if len(recent) >= MAX_FAILURES:
            raise HTTPException(429, "Too many wrong passwords. Wait 5 minutes and try again.")
        if not sentry.store.check_password(body.password):
            recent.append(now)
            sentry.store.audit.append("admin_login_failed", client=ip)
            raise HTTPException(401, "That password is not right.")
        failures.pop(ip, None)
        token = secrets.token_urlsafe(32)
        session = Session(csrf=secrets.token_urlsafe(32), expires=now + SESSION_SECONDS)
        sessions[token] = session
        for old in [t for t, s in sessions.items() if s.expires < now]:
            sessions.pop(old, None)
        response.set_cookie(
            SESSION_COOKIE,
            token,
            max_age=SESSION_SECONDS,
            httponly=True,
            samesite="strict",
            secure=secure_cookies,
            path="/",
        )
        sentry.store.audit.append("admin_login", client=ip)
        return {"csrf": session.csrf}

    @app.get("/api/session")
    def session_info(session: Session = Depends(require_session)) -> dict[str, Any]:
        return {"csrf": session.csrf, "expires": int(session.expires)}

    @app.post("/api/logout")
    def logout(request: Request, response: Response, session: Session = Depends(require_session)) -> dict[str, bool]:
        sessions.pop(request.cookies.get(SESSION_COOKIE, ""), None)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return {"ok": True}

    # -- overview ----------------------------------------------------------
    @app.get("/api/status")
    def status(_: Session = Depends(require_session)) -> dict[str, Any]:
        return {**sentry.status(), "catalog_reviewed": CATALOG_REVIEWED, "open_requests": _open_requests()}

    def _open_requests() -> int:
        return sum(1 for r in sentry.store.requests() if r.get("status") == "open")

    @app.get("/api/summary")
    def summary(days: int = 7, _: Session = Depends(require_session)) -> dict[str, Any]:
        return sentry.events.summary(max(1, min(days, 90)))

    @app.get("/api/events")
    def events(
        limit: int = 200, action: str = "", q: str = "", days: int = 1, _: Session = Depends(require_session)
    ) -> dict[str, Any]:
        sentry.events.flush()
        out = []
        for e in sentry.events.entries(max(1, min(days, 90))):
            if action and e.get("action") != action:
                continue
            if q and q.lower() not in f"{e.get('domain')} {e.get('client')} {e.get('group')}".lower():
                continue
            out.append({k: v for k, v in e.items() if k not in ("hash", "prev_hash")})
            if len(out) >= max(1, min(limit, 2000)):
                break
        return {"events": out}

    # -- policy ------------------------------------------------------------
    @app.get("/api/catalog")
    def catalog(_: Session = Depends(require_session)) -> dict[str, Any]:
        return {
            "reviewed": CATALOG_REVIEWED,
            "categories": [
                {
                    "id": c.id,
                    "name": c.name,
                    "description": c.description,
                    "why": c.why,
                    "default_action": c.default_action,
                    "domains": list(c.domains),
                }
                for c in CATEGORIES
            ],
            "signals": SIGNAL_DOMAINS,
        }

    @app.get("/api/policy")
    def get_policy(_: Session = Depends(require_session)) -> dict[str, Any]:
        return sentry.policy.to_dict()

    @app.put("/api/policy")
    async def put_policy(request: Request, _: Session = Depends(require_session)) -> JSONResponse:
        try:
            data = await request.json()
        except ValueError:
            raise HTTPException(400, "The request body must be JSON.") from None
        if isinstance(data, dict):
            data.pop("version", None)
        try:
            policy = Policy.from_dict(data)
        except PolicyError as exc:
            return JSONResponse({"detail": "The policy was not saved.", "problems": exc.problems}, status_code=422)
        summary_text = _summarise_change(sentry.policy, policy)
        sentry.update_policy(policy, actor=f"admin@{client_ip(request)}", summary=summary_text)
        return JSONResponse({"policy": policy.to_dict(), "changed": summary_text})

    @app.get("/api/check")
    def check(domain: str, client: str = "", _: Session = Depends(require_session)) -> dict[str, Any]:
        try:
            name = normalize_rule(domain)
        except DomainError as exc:
            raise HTTPException(400, str(exc)) from None
        engine = sentry.engine
        d = engine.decide(name, client or None)
        group = engine.group_for(client or None)
        return {
            "domain": name,
            "client": client or None,
            "group": group.name if group else None,
            "action": d.action,
            "category": d.category,
            "rule": d.rule,
            "layer": d.layer,
            "explanation": d.explain(name),
        }

    # -- requests ----------------------------------------------------------
    @app.get("/api/requests")
    def list_requests(_: Session = Depends(require_session)) -> dict[str, Any]:
        return {"requests": sentry.store.requests()}

    @app.post("/api/requests/{request_id}")
    def decide(request_id: str, body: DecisionBody, request: Request, _: Session = Depends(require_session)) -> Any:
        if body.status not in ("approved", "denied"):
            raise HTTPException(400, "status must be approved or denied")
        item = next((r for r in sentry.store.requests() if r["id"] == request_id), None)
        if item is None:
            raise HTTPException(404, "No such request.")
        if body.status == "approved":
            data = sentry.policy.to_dict()
            data.pop("version", None)
            target: dict[str, Any] | None = data
            if body.scope != "global":
                target = next((g for g in data["groups"] if g["name"] == body.scope), None)
            if target is None:
                raise HTTPException(400, f"No group called {body.scope!r}.")
            if item["domain"] in target["block"]:
                target["block"].remove(item["domain"])
            if item["domain"] not in target["allow"]:
                target["allow"].append(item["domain"])
            sentry.update_policy(
                Policy.from_dict(data),
                actor=f"admin@{client_ip(request)}",
                summary=f"approved request {request_id}: allow {item['domain']} ({body.scope})",
            )
        updated = sentry.store.decide_request(request_id, body.status, body.note)
        sentry.store.audit.append("request_decided", id=request_id, status=body.status, scope=body.scope)
        return updated

    # -- deploy ------------------------------------------------------------
    @app.get("/api/exports")
    def export_list(_: Session = Depends(require_session)) -> dict[str, Any]:
        token = sentry.store.feed_token()
        return {
            "formats": [{"id": k, "filename": v[0], "for": v[1]} for k, v in FORMATS.items()],
            "feed_path": f"/feeds/{token}/",
            "firewalls": FIREWALL_FORMATS,
        }

    @app.get("/api/exports/{fmt}")
    def export_file(fmt: str, request: Request, _: Session = Depends(require_session)) -> PlainTextResponse:
        try:
            filename, text = export(sentry.engine, fmt)
        except ValueError as exc:
            raise HTTPException(404, str(exc)) from None
        sentry.store.audit.append("export_downloaded", format=fmt, client=client_ip(request))
        return PlainTextResponse(text, headers={"Content-Disposition": f'attachment; filename="{filename}"'})

    @app.post("/api/feed-token")
    def rotate_feed(request: Request, _: Session = Depends(require_session)) -> dict[str, str]:
        token = sentry.store.rotate_feed_token()
        sentry.store.audit.append("feed_token_rotated", client=client_ip(request))
        return {"feed_path": f"/feeds/{token}/"}

    @app.get("/feeds/{token}/{fmt}", include_in_schema=False)
    def feed(token: str, fmt: str) -> PlainTextResponse:
        """Read-only block lists for firewalls and DNS servers to pull on a schedule (no login, secret URL)."""
        if not hmac.compare_digest(token, sentry.store.feed_token()):
            raise HTTPException(404)
        name = fmt.rsplit(".", 1)[0] if fmt not in FORMATS else fmt
        if name not in FORMATS:
            raise HTTPException(404)
        return PlainTextResponse(export(sentry.engine, name)[1])

    @app.post("/api/firewall")
    def firewall(body: FirewallBody, _: Session = Depends(require_session)) -> dict[str, str]:
        try:
            inp = FirewallInput(body.sentry_ipv4, body.lan, body.sentry_ipv6 or None, body.block_doh_ips)
            return {"rules": firewall_rules(body.format, inp)}
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from None

    # -- integrity ---------------------------------------------------------
    @app.get("/api/verify")
    def verify(_: Session = Depends(require_session)) -> dict[str, Any]:
        days = sentry.events.verify()
        ok, line = sentry.store.audit.verify()
        return {"decision_logs": days, "admin_audit": {"ok": ok, "first_bad_line": line}}

    @app.get("/api/admin-audit")
    def admin_audit(_: Session = Depends(require_session)) -> dict[str, Any]:
        items = list(sentry.store.audit.entries())[-200:]
        return {"entries": [{k: v for k, v in e.items() if k not in ("hash", "prev_hash")} for e in reversed(items)]}

    app.state.sessions = sessions
    return app
