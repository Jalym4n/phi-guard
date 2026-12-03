"""Everything the sentry keeps in its data folder, apart from the policy and the logs.

======================  ======================================================
``secret.key``          32 random bytes: device pseudonyms and the feed token
``admin.json``          the admin password, as a salted scrypt hash
``requests.json``       staff requests for access to a blocked site
``admin-audit.jsonl``   hash-chained record of every admin action
======================  ======================================================

Files holding secrets are created readable by the owner only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from phi_guard import Redactor
from phi_guard.audit import AuditLog

__all__ = ["MIN_PASSWORD_LENGTH", "Store"]

MIN_PASSWORD_LENGTH = 12
_SCRYPT = {"n": 2**15, "r": 8, "p": 1}


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}-", dir=path.parent)
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _scrypt(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, maxmem=64 * 1024 * 1024, dklen=32, **_SCRYPT)


class Store:
    def __init__(self, data_dir: str | os.PathLike[str]) -> None:
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(self.dir / "admin-audit.jsonl")
        self._lock = threading.Lock()
        self._redactor = Redactor(mode="mask")

    # -- secret key --------------------------------------------------------
    def key(self) -> bytes:
        path = self.dir / "secret.key"
        if not path.exists():
            _write_private(path, secrets.token_bytes(32))
        data = path.read_bytes()
        if len(data) < 32:
            raise ValueError(f"{path} is damaged (expected 32 bytes).")
        return data[:32]

    def feed_token(self) -> str:
        """Token for firewall feed URLs.  Derived from the key plus a counter that ``rotate`` bumps."""
        state = self._read_json("feed.json", {"generation": 0})
        msg = f"feed-{state['generation']}".encode()
        return hmac.new(self.key(), msg, hashlib.sha256).hexdigest()[:40]

    def rotate_feed_token(self) -> str:
        state = self._read_json("feed.json", {"generation": 0})
        state["generation"] = int(state["generation"]) + 1
        _write_private(self.dir / "feed.json", json.dumps(state).encode())
        return self.feed_token()

    # -- admin password ----------------------------------------------------
    def has_password(self) -> bool:
        return (self.dir / "admin.json").exists()

    def set_password(self, password: str) -> None:
        if len(password) < MIN_PASSWORD_LENGTH:
            raise ValueError(f"The admin password must be at least {MIN_PASSWORD_LENGTH} characters.")
        salt = secrets.token_bytes(16)
        record = {
            "scheme": "scrypt",
            **_SCRYPT,
            "salt": base64.b64encode(salt).decode(),
            "hash": base64.b64encode(_scrypt(password, salt)).decode(),
            "set": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        _write_private(self.dir / "admin.json", json.dumps(record).encode())

    def check_password(self, password: str) -> bool:
        record = self._read_json("admin.json", None)
        if not record:
            return False
        salt = base64.b64decode(record["salt"])
        expected = base64.b64decode(record["hash"])
        return hmac.compare_digest(_scrypt(password, salt), expected)

    # -- access requests ---------------------------------------------------
    def requests(self) -> list[dict[str, Any]]:
        data = self._read_json("requests.json", [])
        return data if isinstance(data, list) else []

    def add_request(self, domain: str, reason: str, contact: str, client: str | None) -> dict[str, Any]:
        """Save a staff request.  The reason is passed through phi-guard first, so a request that
        mentions a patient ("need to summarise Mr Smith's chart, DOB ...") never stores the details."""
        item = {
            "id": uuid.uuid4().hex[:12],
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "domain": domain,
            "reason": self._redactor.redact(reason[:1000]).text,
            "contact": self._redactor.redact(
                contact[:120], kinds=["OHIP_NUMBER", "SIN", "CREDIT_CARD", "MRN", "DATE_OF_BIRTH"]
            ).text,
            "client": client,
            "status": "open",
        }
        with self._lock:
            items = self.requests()
            items.insert(0, item)
            self._write_json("requests.json", items[:500])
        return item

    def decide_request(self, request_id: str, status: str, note: str = "") -> dict[str, Any] | None:
        if status not in ("approved", "denied"):
            raise ValueError("status must be approved or denied")
        with self._lock:
            items = self.requests()
            for item in items:
                if item["id"] == request_id:
                    item["status"] = status
                    item["decided"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
                    item["note"] = note[:300]
                    self._write_json("requests.json", items)
                    return item
        return None

    # -- helpers -----------------------------------------------------------
    def _read_json(self, name: str, default: Any) -> Any:
        path = self.dir / name
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            return default

    def _write_json(self, name: str, data: Any) -> None:
        _write_private(self.dir / name, json.dumps(data, indent=1).encode())
