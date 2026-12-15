"""Locks, so the servers can take several requests at once without duplicate actions.

Reads (lookups, mails, dashboard pages) run concurrently. Anything that can move money or
change data runs one at a time across all threads AND all processes (MCP server, dashboard,
Slack, admin), because two concurrent decisions could otherwise both see "there is room" and both execute.
Stdlib only.
"""

from __future__ import annotations

import fcntl
import os
import threading
from collections import defaultdict
from pathlib import Path


class ActionLock:
    """Checking and executing write actions happens under this lock.

    In the process: an RLock (the same thread may take it again). Between processes: flock on a lock
    file next to the database. Without a path (tests, memory) only the RLock."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._rlock = threading.RLock()
        self._depth = 0          # changed only by the thread that holds _rlock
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
    """One lock per key, e.g. per case: calls in the same case run in turn, different cases concurrently."""

    def __init__(self):
        self._guard = threading.Lock()
        self._locks: defaultdict[str, threading.RLock] = defaultdict(threading.RLock)

    def __call__(self, key: str) -> threading.RLock:
        with self._guard:
            return self._locks[key]
