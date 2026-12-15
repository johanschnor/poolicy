"""MCP over HTTP with login: poolicy as a central server for Claude.ai, Claude Desktop, Claude Code, Codex and others.

    python3 -m poolicy.mcp_http --db ~/poolicy-data/poolicy.db --public-url https://poolicy.example.com

Transport: MCP Streamable HTTP on /mcp (JSON replies, no SSE stream).
Login, two ways:
  * OAuth 2.1 with PKCE and dynamic client registration. The client (e.g. Claude.ai) sends the user
    to /authorize, where they sign in and choose the case. This is how Claude.ai connectors work.
  * API tokens issued with `python3 -m poolicy.admin issue-token` for e.g. Claude Code and Codex.
Every token is bound to one user and one case. The agent cannot switch cases.

TLS: the server speaks HTTP and by default only listens on 127.0.0.1. Put it behind a reverse proxy
or tunnel with HTTPS (Caddy, nginx, cloudflared), or use --tls-cert/--tls-key. Tokens must never travel over plain HTTP on a network.
Stdlib only.
"""

from __future__ import annotations

import argparse
import html
import json
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler
from typing import Any

from .auth import AuthStore, Principal
from .mcp_server import CaseTools, handle_jsonrpc
from .serving import CLIENT_TIMEOUT, add_tls_args, enable_tls, health, make_server
from .sqlite_store import build_proxy

MAX_BODY = 1_000_000
PENDING_TTL = 600


def _valid_redirect(uri: str) -> bool:
    try:
        u = urllib.parse.urlsplit(uri)
    except ValueError:
        return False
    if u.fragment or not u.netloc:
        return False
    return u.scheme == "https" or (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1"))


class App:
    def __init__(self, db_path: str, public_url: str, *, policy_path: str | None = None,
                 allowed_origins: tuple[str, ...] = ()):
        self.proxy, self.cases = build_proxy(db_path, policy_path=policy_path)
        self.auth = AuthStore(self.proxy.db)
        self.base = public_url.rstrip("/")
        self.resource = self.base + "/mcp"
        self.allowed_origins = {self._origin(self.base), *allowed_origins}
        self._tools: dict[tuple[str, str], CaseTools] = {}
        self._sessions: dict[str, tuple[str, str]] = {}
        self._pending: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()      # the three dicts above are shared by all requests

    @staticmethod
    def _origin(url: str) -> str:
        u = urllib.parse.urlsplit(url)
        return f"{u.scheme}://{u.netloc}"

    def tools_for(self, p: Principal) -> CaseTools:
        key = (p.case_id, p.username)
        with self._lock:
            t = self._tools.get(key)
        if t is not None:
            return t
        from .mcp_server import CASE_LOCKS
        with CASE_LOCKS(p.case_id):        # two first calls in the same case must not both load it
            with self._lock:
                t = self._tools.get(key)
            if t is None:
                t = CaseTools(self.proxy, self.cases, p.case_id, operator=p.username)
                with self._lock:
                    self._tools[key] = t
        return t

    def audit(self, event: str, **data: Any) -> None:
        self.proxy.audit.append(event, **data)

    # --- metadata ---

    def resource_metadata(self) -> dict:
        return {"resource": self.resource, "authorization_servers": [self.base],
                "bearer_methods_supported": ["header"], "resource_name": "poolicy"}

    def as_metadata(self) -> dict:
        return {"issuer": self.base, "authorization_endpoint": self.base + "/authorize",
                "token_endpoint": self.base + "/token", "registration_endpoint": self.base + "/register",
                "response_types_supported": ["code"], "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"], "token_endpoint_auth_methods_supported": ["none"]}

    def www_authenticate(self, error: str | None = None) -> str:
        v = f'Bearer resource_metadata="{self.base}/.well-known/oauth-protected-resource"'
        return v + (f', error="{error}"' if error else "")

    # --- OAuth ---

    def register(self, body: dict) -> tuple[int, dict]:
        uris = body.get("redirect_uris")
        if not isinstance(uris, list) or not uris or not all(isinstance(u, str) and _valid_redirect(u) for u in uris):
            return 400, {"error": "invalid_redirect_uri",
                         "error_description": "redirect_uris must be https or http://localhost"}
        name = str(body.get("client_name") or "unknown client")
        cid = self.auth.register_client(name, uris)
        self.audit("oauth_client_registered", client_id=cid, name=name[:100],
                   redirect_hosts=sorted({urllib.parse.urlsplit(u).netloc for u in uris}))
        return 201, {"client_id": cid, "client_name": name, "redirect_uris": uris,
                     "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                     "token_endpoint_auth_method": "none"}

    def start_authorize(self, q: dict[str, str]) -> tuple[int, str]:
        cid, redirect = q.get("client_id", ""), q.get("redirect_uri", "")
        allowed = self.auth.client_redirects(cid)
        if allowed is None or redirect not in allowed:
            return 400, page("Invalid request", "<p>Unknown client or redirect address. Nothing happened.</p>")
        if q.get("response_type") != "code" or q.get("code_challenge_method") != "S256" or not q.get("code_challenge"):
            return 400, page("Invalid request", "<p>The client must use PKCE (S256).</p>")
        if q.get("resource") and q["resource"].rstrip("/") != self.resource:
            return 400, page("Invalid request", "<p>The request is for a different server.</p>")
        req = secrets.token_urlsafe(24)
        with self._lock:
            self._gc_pending()
            self._pending[req] = {**q, "at": time.time()}
        return 200, login_form(req, self._client_name(cid), urllib.parse.urlsplit(redirect).netloc)

    def finish_authorize(self, form: dict[str, str]) -> tuple[int, str, str | None]:
        with self._lock:
            pend = self._pending.get(form.get("req", ""))
        if pend is None:
            return 400, page("Expired", "<p>The sign-in page has expired. Start the connection again.</p>"), None
        user, case_id = form.get("username", "").strip(), form.get("case_id", "").strip()
        client_name = self._client_name(pend["client_id"])
        host = urllib.parse.urlsplit(pend["redirect_uri"]).netloc
        if self.auth.locked_out(user):
            self.audit("login_locked_out", username=user)
            return 429, login_form(form["req"], client_name, host, "Too many attempts. Wait 15 minutes."), None
        if not self.auth.login(user, form.get("password", "")):
            self.audit("login_failed", username=user)
            return 401, login_form(form["req"], client_name, host, "Wrong username or password."), None
        if not self.auth.has_access(user, case_id):
            self.audit("login_case_denied", username=user, case_id=case_id)
            return 403, login_form(form["req"], client_name, host, f"You do not have access to the case {html.escape(case_id)}."), None
        with self._lock:      # only one code per sign-in page, even with two concurrent submissions
            if self._pending.pop(form["req"], None) is None:
                return 400, page("Expired", "<p>The sign-in page has expired. Start the connection again.</p>"), None
        code = self.auth.issue_code(client_id=pend["client_id"], redirect_uri=pend["redirect_uri"],
                                    challenge=pend["code_challenge"], username=user, case_id=case_id)
        self.audit("login_succeeded", username=user, case_id=case_id, client_id=pend["client_id"])
        params = {"code": code, **({"state": pend["state"]} if pend.get("state") else {})}
        sep = "&" if "?" in pend["redirect_uri"] else "?"
        return 303, "", pend["redirect_uri"] + sep + urllib.parse.urlencode(params)

    def token(self, form: dict[str, str]) -> tuple[int, dict]:
        gt, cid = form.get("grant_type"), form.get("client_id", "")
        if gt == "authorization_code":
            p = self.auth.redeem_code(code=form.get("code", ""), client_id=cid,
                                      redirect_uri=form.get("redirect_uri", ""), verifier=form.get("code_verifier", ""))
            if p is None:
                self.audit("token_denied", client_id=cid, grant="authorization_code")
                return 400, {"error": "invalid_grant"}
            self.audit("token_issued", username=p.username, case_id=p.case_id, client_id=cid)
            return 200, self.auth.issue_tokens(p)
        if gt == "refresh_token":
            t = self.auth.refresh(form.get("refresh_token", ""), cid)
            if t is None:
                self.audit("token_denied", client_id=cid, grant="refresh_token")
                return 400, {"error": "invalid_grant"}
            return 200, t
        return 400, {"error": "unsupported_grant_type"}

    def _client_name(self, cid: str) -> str:
        r = self.auth.db.execute("SELECT name FROM oauth_clients WHERE client_id=?", (cid,)).fetchone()
        return r["name"] if r else "unknown client"

    def _gc_pending(self) -> None:
        cutoff = time.time() - PENDING_TTL
        for k in [k for k, v in self._pending.items() if v["at"] < cutoff]:
            del self._pending[k]

    # --- MCP ---

    def mcp(self, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, str], dict | None]:
        auth = headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return 401, {"WWW-Authenticate": self.www_authenticate()}, None
        p = self.auth.authenticate(auth[7:].strip())
        if p is None:
            self.audit("auth_denied", reason="invalid_token")
            return 401, {"WWW-Authenticate": self.www_authenticate("invalid_token")}, None
        try:
            msg = json.loads(body or b"null")
        except json.JSONDecodeError:
            return 400, {}, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
        if not isinstance(msg, dict):
            return 400, {}, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Batches are not supported"}}

        extra: dict[str, str] = {}
        sid = headers.get("mcp-session-id")
        if msg.get("method") == "initialize":
            sid = secrets.token_urlsafe(24)
            with self._lock:
                self._sessions[sid] = (p.username, p.case_id)
            extra["Mcp-Session-Id"] = sid
        elif sid is not None:
            with self._lock:
                owner = self._sessions.get(sid)
            if owner is None:
                return 404, {}, None                       # the client must initialise again
            if owner != (p.username, p.case_id):
                return 403, {}, None
        reply = handle_jsonrpc(msg, self.tools_for(p))
        if reply is None:
            return 202, extra, None
        return 200, extra, reply

    def end_session(self, headers: dict[str, str]) -> int:
        sid = headers.get("mcp-session-id")
        p = self.auth.authenticate(headers.get("authorization", "")[7:].strip())
        with self._lock:
            if sid and p and self._sessions.get(sid) == (p.username, p.case_id):
                del self._sessions[sid]
                return 204
        return 404

    def origin_ok(self, headers: dict[str, str]) -> bool:
        o = headers.get("origin")
        return o is None or o in self.allowed_origins


# ---------- HTML ----------

def page(title: str, body: str) -> str:
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{html.escape(title)} · poolicy</title>
<style>body{{font:16px/1.5 system-ui,sans-serif;max-width:26rem;margin:4rem auto;padding:0 1rem;color:#1a1a1a}}
label{{display:block;margin-top:1rem;font-weight:600}}input{{width:100%;padding:.5rem;font:inherit;box-sizing:border-box}}
button{{margin-top:1.5rem;width:100%;padding:.6rem;font:inherit;font-weight:600;background:#1a1a1a;color:#fff;border:0;border-radius:6px}}
.err{{background:#fdecea;color:#8a1c12;padding:.6rem;border-radius:6px}}.muted{{color:#555;font-size:.9rem}}</style>
</head><body><h1>{html.escape(title)}</h1>{body}</body></html>"""


def login_form(req: str, client: str, host: str, error: str = "") -> str:
    err = f'<p class="err">{error}</p>' if error else ""
    return page("Sign in to poolicy", f"""{err}
<p><b>{html.escape(client)}</b> ({html.escape(host)}) is asking for access to one case through poolicy.
The agent only sees the case's data with personal data hidden, and anything over the limits needs approval.</p>
<form method="post" action="/authorize">
<input type="hidden" name="req" value="{html.escape(req)}">
<label for="u">Username</label><input id="u" name="username" autocomplete="username" required>
<label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<label for="c">Case</label><input id="c" name="case_id" placeholder="e.g. CASE-1" required>
<button type="submit">Sign in and grant access</button></form>
<p class="muted">Access only applies to the case you choose, and can be withdrawn by an administrator.</p>""")


# ---------- HTTP ----------

def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        server_version = "poolicy"
        sys_version = ""

        def _headers(self) -> dict[str, str]:
            return {k.lower(): v for k, v in self.headers.items()}

        def _body(self) -> bytes | None:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                self._send(413, {"error": "too_large"})
                return None
            return self.rfile.read(n)

        def _send(self, code: int, payload: Any = None, headers: dict[str, str] | None = None, ctype="application/json"):
            data = b""
            if payload is not None:
                data = (payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)).encode()
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            if data:
                self.send_header("Content-Type", ctype + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if ctype == "text/html":
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'")
            self.end_headers()
            self.wfile.write(data)

        def _form(self, body: bytes) -> dict[str, str]:
            return {k: v[0] for k, v in urllib.parse.parse_qs(body.decode("utf-8", "replace")).items()}

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if path == "/healthz":
                return self._send(*health(app.proxy.db))
            if path.startswith("/.well-known/oauth-protected-resource"):
                return self._send(200, app.resource_metadata())
            if path == "/.well-known/oauth-authorization-server":
                return self._send(200, app.as_metadata())
            if path == "/authorize":
                code, body = app.start_authorize({k: v[0] for k, v in urllib.parse.parse_qs(query).items()})
                return self._send(code, body, ctype="text/html")
            if path == "/mcp":
                return self._send(405, None, {"Allow": "POST, DELETE"})
            return self._send(404, {"error": "not_found"})

        def do_POST(self):
            path = self.path.partition("?")[0]
            h = self._headers()
            if not app.origin_ok(h):
                app.audit("origin_rejected", origin=h.get("origin", "")[:200])
                return self._send(403, {"error": "origin_not_allowed"})
            body = self._body()
            if body is None:
                return
            try:
                if path == "/mcp":
                    code, extra, reply = app.mcp(h, body)
                    return self._send(code, reply, extra)
                if path == "/register":
                    try:
                        data = json.loads(body or b"{}")
                    except json.JSONDecodeError:
                        data = None
                    if not isinstance(data, dict):
                        return self._send(400, {"error": "invalid_client_metadata"})
                    return self._send(*app.register(data))
                if path == "/authorize":
                    code, page_html, location = app.finish_authorize(self._form(body))
                    if location:
                        return self._send(303, None, {"Location": location})
                    return self._send(code, page_html, ctype="text/html")
                if path == "/token":
                    return self._send(*app.token(self._form(body)))
            except Exception as exc:     # fail closed
                print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
                return self._send(500, {"error": "server_error"})
            return self._send(404, {"error": "not_found"})

        def do_DELETE(self):
            if self.path.partition("?")[0] != "/mcp":
                return self._send(404, {"error": "not_found"})
            return self._send(app.end_session(self._headers()))

        def log_message(self, fmt, *args):   # no tokens or queries in the log
            print(f"{self.command} {self.path.partition('?')[0]} -> {args[1] if len(args) > 1 else ''}", file=sys.stderr)

    return Handler


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="poolicy: MCP over HTTP with login")
    ap.add_argument("--db", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--public-url", help="The address clients use, e.g. https://poolicy.example.com (default: http://host:port)")
    ap.add_argument("--allow-origin", action="append", default=[], help="Extra allowed Origin header")
    ap.add_argument("--policy")
    add_tls_args(ap)
    a = ap.parse_args(argv)
    scheme = "https" if a.tls_cert else "http"
    public = a.public_url or f"{scheme}://{a.host}:{a.port}"
    if not public.startswith("https://") and a.host not in ("127.0.0.1", "localhost", "::1"):
        print("Warning: tokens are sent without HTTPS. Use --tls-cert/--tls-key or a TLS proxy in front.", file=sys.stderr)
    app = App(a.db, public, policy_path=a.policy, allowed_origins=tuple(a.allow_origin))
    handler = make_handler(app)
    handler.timeout = CLIENT_TIMEOUT
    server = make_server((a.host, a.port), handler, db=app.proxy.db)
    enable_tls(server, a.tls_cert, a.tls_key)
    print(f"poolicy MCP: {public}/mcp  (listening on {a.host}:{a.port})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
