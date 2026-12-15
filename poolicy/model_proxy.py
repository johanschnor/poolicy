"""Proxy foran selve model-API'et: personoplysninger bliver skjult, før en prompt forlader huset.

MCP-serveren beskytter data, der går gennem poolicys værktøjer. Men et program kan også sende tekst
direkte til modellen: en indsat mail, et kundenotat, et regneark. Denne proxy står mellem programmet
og udbyderens API og skjuler navne, e-mails, CPR, kort, adresser og helbredsord i alt, der sendes.
Svaret fra modellen får de rigtige værdier sat ind igen, så programmet virker som før.

    python3 -m poolicy.model_proxy --upstream https://api.example-llm.com --port 8767

Programmet peges på http://127.0.0.1:8767 i stedet for udbyderen (de fleste SDK'er har en base-URL,
fx ANTHROPIC_BASE_URL eller OPENAI_BASE_URL). API-nøglen sendes videre uændret og logges aldrig.

Udbyderneutral: proxyen kender ikke nogen udbyders format. Den går hele JSON-kroppen igennem og
skjuler tekst i alle felter, undtagen strukturelle felter (model, role, id ...) og værktøjsskemaer.

Samtaler: send headeren X-Poolicy-Session (fx et samtale-id), så samme person får samme pladsholder
i hele samtalen. Uden headeren deler alle kald én session.

Grænser:
  * Streaming (SSE) sendes igennem uændret. Pladsholderne bliver stående i svaret, fordi en pladsholder
    kan være delt over flere bidder. Data er stadig skjult for udbyderen; programmet ser [[NAME_1]].
  * Andet end JSON (fx filupload) afvises (415), fordi proxyen ikke kan se, hvad det indeholder.
  * Billeder og base64-data skjules ikke. Tekst i billeder kan ikke læses af proxyen.

Kun stdlib.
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

# Felter, der beskriver strukturen og ikke indeholder brugerens tekst.
STRUCTURAL = frozenset({"model", "role", "type", "id", "tool_use_id", "tool_call_id", "call_id", "name",
                        "media_type", "mime_type", "signature", "cache_control", "stop_reason", "finish_reason",
                        "object", "encoding_format", "tool_choice", "stream", "data", "detail", "format",
                        "anthropic_version", "service_tier", "reasoning_effort", "modalities"})
# Del-træer, som udvikleren har skrevet (værktøjsskemaer), og som skal være uændrede.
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
    """Sæt rigtige værdier ind for pladsholdere fra denne session. Ukendte pladsholdere bliver stående."""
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
            raise ValueError("Upstream skal være https (http kun til localhost).")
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
        """Returnerer (status, headers, krop). Kroppen er bytes eller et svar-objekt til streaming."""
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
            return status, rheaders, resp          # streames igennem uændret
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
            except Exception as exc:     # fail closed: intet sendes videre ved en uventet fejl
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

        def log_message(self, fmt, *args):   # ingen URL'er eller headers i loggen
            pass

    return Handler


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="poolicy foran et model-API: skjuler persondata i alle prompts")
    ap.add_argument("--upstream", required=True, help="Udbyderens API-adresse, fx https://api.example-llm.com")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8767)
    ap.add_argument("--audit", help="Sti til audit-log (standard: kun i hukommelsen)")
    ap.add_argument("--policy", help="Sti til policy.json")
    a = ap.parse_args(argv)
    proxy = ModelProxy(a.upstream, audit=AuditLog(a.audit) if a.audit else None,
                       policy=load_policy(a.policy) if a.policy else None)
    server = make_server((a.host, a.port), make_handler(proxy))
    print(f"poolicy model-proxy på http://{a.host}:{a.port} -> {proxy.upstream}", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
