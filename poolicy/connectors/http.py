"""Lille HTTP-klient til forbindelserne (kun stdlib). Fejlbeskeder indeholder aldrig nøgler."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Callable

Transport = Callable[[str, str, dict[str, str], bytes | None], tuple[int, bytes]]


def urllib_transport(method: str, url: str, headers: dict[str, str], body: bytes | None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def request_json(transport: Transport, method: str, url: str, headers: dict[str, str],
                 payload: Any = None) -> tuple[int, Any]:
    body = json.dumps(payload).encode() if payload is not None else None
    h = {"Accept": "application/json", **headers}
    if body is not None:
        h["Content-Type"] = "application/json"
    status, raw = transport(method, url, h, body)
    try:
        data = json.loads(raw or b"null")
    except json.JSONDecodeError:
        data = None
    return status, data
