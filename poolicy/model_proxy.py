"""Proxy in front of the model API itself: personal data is hidden before a prompt leaves the building.

The MCP server protects data that goes through poolicy's tools. But a program can also send text
directly to the model: a pasted mail, a customer note, a spreadsheet. This proxy sits between the program
and the provider's API and hides names, emails, CPR numbers, cards, addresses and health terms in everything sent.
The model's reply gets the real values put back, so the program works as before.

    python3 -m poolicy.model_proxy --upstream https://api.example-llm.com --port 8767

Point the program at http://127.0.0.1:8767 instead of the provider (most SDKs have a base URL,
e.g. ANTHROPIC_BASE_URL or OPENAI_BASE_URL). The API key is passed on unchanged and never logged.

Provider-neutral: the proxy knows no provider's format. It walks the whole JSON body and
hides text in every field, except structural fields (model, role, id ...) and tool schemas.

Conversations: send the X-Poolicy-Session header (e.g. a conversation id), so the same person gets the same
placeholder throughout the conversation. Without the header all calls share one session.

Limits:
  * Streaming (SSE) is passed through unchanged. Placeholders stay in the reply, because a placeholder
    may be split across several chunks. Data is still hidden from the provider; the program sees [[NAME_1]].
  * Anything other than JSON (e.g. file uploads) is refused (415), because the proxy cannot see what it contains.
  * Images and base64 data are not hidden. The proxy cannot read text in images.

Stdlib only.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler
from typing import Any

from .audit import AuditLog
from .policy import load_policy
from .redaction import TOKEN_RE, Vault
from .serving import make_server

# Fields that describe the structure and hold no user text.
STRUCTURAL = frozenset({"model", "role", "type", "id", "tool_use_id", "tool_call_id", "call_id", "name",
                        "media_type", "mime_type", "signature", "cache_control", "stop_reason", "finish_reason",
                        "object", "encoding_format", "tool_choice", "stream", "data", "detail", "format",
                        "anthropic_version", "service_tier", "reasoning_effort", "modalities"})
# Subtrees written by the developer (tool schemas) that must stay unchanged.
SKIP_SUBTREES = frozenset({"tools", "functions", "input_schema", "parameters", "response_format", "json_schema",
                           "output_schema", "metadata"})
HOP_BY_HOP = frozenset({"host", "content-length", "connection", "keep-alive", "transfer-encoding", "te", "trailer",
                        "upgrade", "proxy-authorization", "proxy-connection", "accept-encoding", "x-poolicy-session"})
MAX_BODY = 20 * 1024 * 1024
MAX_SESSIONS = 1000


def redact_body(obj: Any, vault: Vault, key: str | None = None) -> Any:
    if key in SKIP_SUBTREES:
        return obj
    if isinstance(obj, str):
        if key in STRUCTURAL or obj.startswith("data:"):
            return obj
        return vault.redact(obj)
    if isinstance(obj, dict):
        return {k: redact_body(v, vault, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_body(v, vault, key) for v in obj]
    return obj


def resolve_body(obj: Any, vault: Vault) -> Any:
    """Put real values back for placeholders from this session. Unknown placeholders stay as they are."""
    if isinstance(obj, str):
        def sub(m):
            try:
                return vault.resolve(m.group(0))
            except Exception:
                return m.group(0)
        return TOKEN_RE.sub(sub, obj)
    if isinstance(obj, dict):
        return {k: resolve_body(v, vault) for k, v in obj.items()}
    if isinstance(obj, list):
        return [resolve_body(v, vault) for v in obj]
    return obj


class ModelProxy:
    def __init__(self, upstream: str, *, audit: AuditLog | None = None, policy=None, timeout: float = 600):
        u = urllib.parse.urlsplit(upstream)
        local = u.hostname in ("localhost", "127.0.0.1", "::1")
        if u.scheme != "https" and not (u.scheme == "http" and local):
            raise ValueError("Upstream must be https (http only for localhost).")
        self.upstream = upstream.rstrip("/")
        self.audit = audit or AuditLog()
        self.policy = policy or load_policy()
        self.timeout = timeout
        self._sessions: OrderedDict[str, Vault] = OrderedDict()
        self._lock = threading.Lock()

    def vault(self, session: str) -> Vault:
        with self._lock:
            v = self._sessions.get(session)
            if v is None:
                v = Vault(f"model:{session}", detect_names=self.policy.detect_names,
                          detect_prose=self.policy.detect_prose)
                self._sessions[session] = v
                while len(self._sessions) > MAX_SESSIONS:
                    self._sessions.popitem(last=False)
            self._sessions.move_to_end(session)
            return v

    def forward(self, method: str, path: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], Any]:
        """Returns (status, headers, body). The body is bytes or a response object for streaming."""
        session = headers.get("x-poolicy-session") or "default"
        vault = self.vault(session)
        before = len(vault.raw_values())
        if body:
            ctype = headers.get("content-type", "")
            if "json" not in ctype:
                self.audit.append("model_api_refused", session=session, path=path, reason="not_json")
                return 415, {"content-type": "application/json"}, json.dumps(
                    {"error": "poolicy: only JSON bodies are forwarded"}).encode()
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                return 400, {"content-type": "application/json"}, b'{"error": "poolicy: invalid JSON"}'
            body = json.dumps(redact_body(payload, vault), ensure_ascii=False).encode()
        out_headers = {k: v for k, v in headers.items() if k.lower() not in HOP_BY_HOP}
        out_headers["Accept-Encoding"] = "identity"
        req = urllib.request.Request(self.upstream + path, data=body or None, method=method, headers=out_headers)
        kinds = sorted({TOKEN_RE.match(t).group(1) for t in vault.tokens()[before:]})
        self.audit.append("model_api_call", session=session, path=urllib.parse.urlsplit(path).path,
                          new_hidden_values=len(vault.raw_values()) - before, kinds=kinds)
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            resp = e
        except urllib.error.URLError as e:
            return 502, {"content-type": "application/json"}, json.dumps(
                {"error": f"poolicy: upstream unreachable ({type(e.reason).__name__})"}).encode()
        status = resp.status if hasattr(resp, "status") else resp.code
        rheaders = {k: v for k, v in resp.headers.items() if k.lower() not in HOP_BY_HOP | {"content-encoding"}}
        ctype = resp.headers.get("content-type", "")
        if "text/event-stream" in ctype:
            return status, rheaders, resp          # streamed through unchanged
        with resp:
            data = resp.read()
        if "json" in ctype and data:
            try:
                data = json.dumps(resolve_body(json.loads(data), vault), ensure_ascii=False).encode()
            except json.JSONDecodeError:
                pass
        return status, rheaders, data


def make_handler(proxy: ModelProxy):
    class Handler(BaseHTTPRequestHandler):
        server_version = "poolicy-model-proxy"

        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self.send_error(413)
                return
            body = self.rfile.read(length) if length else b""
            headers = {k.lower(): v for k, v in self.headers.items()}
            try:
                status, rheaders, data = proxy.forward(self.command, self.path, headers, body)
            except Exception as exc:     # fail closed: nothing is passed on after an unexpected error
                proxy.audit.append("model_api_error", error=type(exc).__name__)
                status, rheaders, data = 500, {"content-type": "application/json"}, json.dumps(
                    {"error": f"poolicy: internal error ({type(exc).__name__}); nothing was forwarded"}).encode()
            self.send_response(status)
            for k, v in rheaders.items():
                self.send_header(k, v)
            if isinstance(data, bytes):
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_header("Connection", "close")
            self.end_headers()
            with data:
                while True:
                    chunk = data.read1(65536) if hasattr(data, "read1") else data.read(65536)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _handle

        def log_message(self, fmt, *args):   # no URLs or headers in the log
            pass

    return Handler


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="poolicy in front of a model API: hides personal data in every prompt")
    ap.add_argument("--upstream", required=True, help="The provider's API address, e.g. https://api.example-llm.com")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8767)
    ap.add_argument("--audit", help="Path to the audit log (default: in memory only)")
    ap.add_argument("--policy", help="Path to policy.json")
    a = ap.parse_args(argv)
    proxy = ModelProxy(a.upstream, audit=AuditLog(a.audit) if a.audit else None,
                       policy=load_policy(a.policy) if a.policy else None)
    server = make_server((a.host, a.port), make_handler(proxy))
    print(f"poolicy model proxy on http://{a.host}:{a.port} -> {proxy.upstream}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
