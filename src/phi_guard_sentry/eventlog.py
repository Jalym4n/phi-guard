"""The decision log: one hash-chained JSON Lines file per day (UTC).

Only lookups that matched an AI rule are written; ordinary browsing never is.
The chain uses the same format as ``phi_guard.AuditLog``, so each day's file
can be checked with the same verifier.  Writes happen on a background thread
in small batches so a busy network never waits on the disk.

Device identity follows the policy's ``client_ids`` setting:

* ``ip``: the device's address (needed to walk up to a specific computer);
* ``pseudonym`` (default): a keyed hash such as ``device-3f9a1c0b2e``.  The
  same device always gets the same label, but the address cannot be read
  back from the log without the key kept in the data folder;
* ``none``: no device information at all.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import queue
import threading
import time
from collections import Counter, deque
from collections.abc import Iterator
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from phi_guard.audit import AuditLog, entry_hash

from .policy import Decision

__all__ = ["EventLog", "Stats"]

_FILE_PREFIX = "decisions-"


class Stats:
    """Counters since the sentry started.  Kept in memory only."""

    def __init__(self) -> None:
        self.started = time.time()
        self.queries = 0
        self.ai_lookups = 0
        self.blocked = 0
        self.monitored = 0
        self.allowed_ai = 0
        self.refused = 0
        self.rate_limited = 0
        self.errors = 0
        self.by_category: Counter[str] = Counter()

    def to_dict(self) -> dict[str, Any]:
        return {
            "uptime_s": int(time.time() - self.started),
            "queries": self.queries,
            "ai_lookups": self.ai_lookups,
            "blocked": self.blocked,
            "monitored": self.monitored,
            "allowed_ai": self.allowed_ai,
            "refused": self.refused,
            "rate_limited": self.rate_limited,
            "errors": self.errors,
            "by_category": dict(self.by_category),
        }


class EventLog:
    def __init__(self, directory: str | os.PathLike[str], key: bytes, retention_days: int = 90) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._key = key
        self.retention_days = retention_days
        self.recent: deque[dict[str, Any]] = deque(maxlen=500)
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=100_000)
        self._chain: dict[str, tuple[int, str]] = {}
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.dropped = 0

    # -- device identity ---------------------------------------------------
    def client_label(self, ip: str | None, mode: str) -> str | None:
        if not ip or mode == "none":
            return None
        if mode == "ip":
            return ip
        digest = hmac.new(self._key, ip.encode("ascii", "replace"), hashlib.sha256).hexdigest()
        return f"device-{digest[:10]}"

    # -- writing -----------------------------------------------------------
    def start(self) -> None:
        if self._thread is None:
            self.prune()
            self._thread = threading.Thread(target=self._run, name="sentry-eventlog", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        if self._thread is not None:
            self._queue.put(None)
            self._thread.join(timeout=10)
            self._thread = None

    def record(
        self,
        decision: Decision,
        name: str,
        qtype: str,
        client_ip: str | None,
        client_mode: str,
        via: str = "query",
        cname_of: str | None = None,
    ) -> dict[str, Any]:
        event: dict[str, Any] = {
            "event": "dns_decision",
            "action": decision.action,
            "domain": name,
            "qtype": qtype,
            "category": decision.category,
            "rule": decision.rule,
            "layer": decision.layer,
            "group": decision.group,
            "client": self.client_label(client_ip, client_mode),
            "via": via,
        }
        if cname_of:
            event["cname_of"] = cname_of
        event["ts"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.recent.appendleft(event)
        if self._thread is None:
            self._write([event])
        else:
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                self.dropped += 1
        return event

    def flush(self) -> None:
        """Wait until everything queued so far is on disk."""
        if self._thread is None:
            return
        done = threading.Event()
        self._queue.put({"__flush__": done})
        done.wait(timeout=10)

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            batch = [item]
            while len(batch) < 500:
                try:
                    nxt = self._queue.get_nowait()
                except queue.Empty:
                    break
                if nxt is None:
                    self._write([e for e in batch if "__flush__" not in e])
                    self._signal(batch)
                    return
                batch.append(nxt)
            self._write([e for e in batch if "__flush__" not in e])
            self._signal(batch)

    @staticmethod
    def _signal(batch: list[dict[str, Any]]) -> None:
        for e in batch:
            if "__flush__" in e:
                e["__flush__"].set()

    def path_for(self, day: date) -> Path:
        return self.dir / f"{_FILE_PREFIX}{day.isoformat()}.jsonl"

    def _tail(self, path: Path) -> tuple[int, str]:
        key = path.name
        if key not in self._chain:
            log = AuditLog(path)
            self._chain[key] = log._last()
        return self._chain[key]

    def _write(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        with self._lock:
            by_file: dict[Path, list[dict[str, Any]]] = {}
            for e in events:
                day = datetime.fromisoformat(e["ts"]).date()
                by_file.setdefault(self.path_for(day), []).append(e)
            for path, items in by_file.items():
                seq, prev = self._tail(path)
                lines = []
                for e in items:
                    seq += 1
                    entry = {"seq": seq, **e, "prev_hash": prev}
                    entry["hash"] = entry_hash(entry)
                    prev = entry["hash"]
                    lines.append(json.dumps(entry, ensure_ascii=False))
                with path.open("a", encoding="utf-8") as fh:
                    fh.write("\n".join(lines) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
                self._chain[path.name] = (seq, prev)

    # -- reading -----------------------------------------------------------
    def files(self) -> list[Path]:
        return sorted(self.dir.glob(f"{_FILE_PREFIX}*.jsonl"))

    def entries(self, days: int = 1) -> Iterator[dict[str, Any]]:
        """Entries from the last ``days`` days, newest file first, newest entry first."""
        today = datetime.now(timezone.utc).date()
        for i in range(days):
            path = self.path_for(today - timedelta(days=i))
            if not path.exists():
                continue
            lines = path.read_text(encoding="utf-8").splitlines()
            for line in reversed(lines):
                if line.strip():
                    try:
                        yield json.loads(line)
                    except ValueError:
                        continue

    def summary(self, days: int = 7) -> dict[str, Any]:
        per_day: dict[str, Counter[str]] = {}
        categories: Counter[str] = Counter()
        domains: Counter[str] = Counter()
        clients: Counter[str] = Counter()
        groups: Counter[str] = Counter()
        actions: Counter[str] = Counter()
        today = datetime.now(timezone.utc).date()
        for i in range(days):
            per_day[(today - timedelta(days=i)).isoformat()] = Counter()
        for e in self.entries(days):
            act = e.get("action", "")
            actions[act] += 1
            day = str(e.get("ts", ""))[:10]
            if day in per_day:
                per_day[day][act] += 1
            categories[str(e.get("category"))] += 1
            if act in ("block", "monitor"):
                domains[str(e.get("domain"))] += 1
                if e.get("client"):
                    clients[str(e["client"])] += 1
            groups[str(e.get("group") or "Default")] += 1
        return {
            "days": days,
            "actions": dict(actions),
            "per_day": [{"day": d, **dict(c)} for d, c in sorted(per_day.items())],
            "categories": categories.most_common(),
            "top_domains": domains.most_common(10),
            "top_devices": clients.most_common(10),
            "groups": groups.most_common(),
        }

    def verify(self) -> list[dict[str, Any]]:
        self.flush()
        out = []
        for path in self.files():
            ok, line = AuditLog(path).verify()
            out.append({"file": path.name, "ok": ok, "first_bad_line": line})
        return out

    def prune(self) -> list[str]:
        """Delete day files older than the retention period.  Returns the names removed."""
        if self.retention_days <= 0:
            return []
        cutoff = datetime.now(timezone.utc).date() - timedelta(days=self.retention_days)
        removed = []
        for path in self.files():
            try:
                day = date.fromisoformat(path.stem[len(_FILE_PREFIX) :])
            except ValueError:
                continue
            if day < cutoff:
                path.unlink(missing_ok=True)
                removed.append(path.name)
        return removed
