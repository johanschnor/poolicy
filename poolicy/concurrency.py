"""Låse, så serverne kan tage flere forespørgsler på én gang uden at give dobbelte handlinger.

Læsninger (opslag, mails, sider i dashboardet) kører samtidig. Det, der kan flytte penge eller
ændre data, kører én ad gangen på tværs af alle tråde OG alle processer (MCP-server, dashboard,
Slack, admin), fordi to samtidige beslutninger ellers begge kunne se "der er plads" og begge udføre.
Kun stdlib.
"""

from __future__ import annotations

import fcntl
import os
import threading
from collections import defaultdict
from pathlib import Path


class ActionLock:
    """Kontrol og udførelse af skrivende handlinger sker under denne lås.

    I processen: en RLock (samme tråd må tage den igen). Mellem processer: flock på en låsefil ved
    siden af databasen. Uden sti (tests, hukommelse) kun RLock."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._rlock = threading.RLock()
        self._depth = 0          # ændres kun af den tråd, der har _rlock
        self._fd: int | None = None

    def __enter__(self) -> "ActionLock":
        self._rlock.acquire()
        try:
            if self._depth == 0 and self.path is not None:
                fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                except BaseException:
                    os.close(fd)
                    raise
                self._fd = fd
            self._depth += 1
        except BaseException:
            self._rlock.release()
            raise
        return self

    def __exit__(self, *exc) -> None:
        self._depth -= 1
        try:
            if self._depth == 0 and self._fd is not None:
                fd, self._fd = self._fd, None
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)
        finally:
            self._rlock.release()


class KeyedLocks:
    """Én lås pr. nøgle, fx pr. sag: kald i samme sag kører efter hinanden, forskellige sager samtidig."""

    def __init__(self):
        self._guard = threading.Lock()
        self._locks: defaultdict[str, threading.RLock] = defaultdict(threading.RLock)

    def __call__(self, key: str) -> threading.RLock:
        with self._guard:
            return self._locks[key]
