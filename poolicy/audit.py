"""Append-only audit log with a hash chain (§13). Holds tokens, never raw sensitive values."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._entries: list[dict[str, Any]] = []
        self._lock = threading.RLock()     # flock separates processes; this separates threads in one process
        self._reload()

    def _reload(self) -> None:
        """Several processes (MCP server, approval CLI) can write to the same file."""
        if self.path and self.path.exists():
            self._entries = [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines()
                             if line.strip()]

    @staticmethod
    def _hash(prev: str, body: dict[str, Any]) -> str:
        payload = prev + json.dumps(body, sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def append(self, event: str, **data: Any) -> dict[str, Any]:
        with self._lock:
            return self._append_locked(event, data)

    def _append_locked(self, event: str, data: dict[str, Any]) -> dict[str, Any]:
        if not self.path:
            return self._append(event, data)
        # Created as 0600: the log can hold case data, so only the owner may read it (whatever the umask).
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)          # one writer at a time; the chain must not fork
            try:
                self._reload()
                entry = self._append(event, data)
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
                f.flush()
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        return entry

    def _append(self, event: str, data: dict[str, Any]) -> dict[str, Any]:
        prev = self._entries[-1]["hash"] if self._entries else GENESIS
        body = {"seq": len(self._entries), "ts": time.time(), "event": event, "data": data}
        entry = {**body, "prev": prev, "hash": self._hash(prev, body)}
        self._entries.append(entry)
        return entry

    def entries(self) -> list[dict[str, Any]]:
        with self._lock:
            self._reload()
            return [dict(e) for e in self._entries]

    def verify(self) -> bool:
        with self._lock:
            self._reload()
            entries = list(self._entries)
        prev = GENESIS
        for i, e in enumerate(entries):
            body = {k: e[k] for k in ("seq", "ts", "event", "data")}
            if e["seq"] != i or e["prev"] != prev or e["hash"] != self._hash(prev, body):
                return False
            prev = e["hash"]
        return True
