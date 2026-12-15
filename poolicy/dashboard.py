"""Web-dashboard til godkendelser: køen, detaljer, Godkend/Afvis og historik.

    python3 -m poolicy.dashboard --db ~/poolicy-data/poolicy.db --port 8766

Kun brugere med rollen approver kan logge ind (python3 -m poolicy.admin grant-role alice approver).
Dashboardet viser rå værdier (navne, betalingsmidler), fordi godkenderen skal se, hvad der godkendes;
det er derfor en side for mennesker i virksomheden og bør kun være tilgængelig internt eller bag HTTPS.

Sikkerhed: login med samme brugere og spærring som MCP-serveren, sessionscookie med HttpOnly og
SameSite=Strict, CSRF-token på alle handlinger, Origin-tjek, ingen indlejring i andre sider.
Proxyen afviser stadig selvgodkendelse og genkontrollerer reglerne ved godkendelse. Kun stdlib.
"""

from __future__ import annotations

import argparse
import hmac
import html
import json
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler
from typing import Any

from .approvals import Approver, Ticket
from .auth import AuthStore
from .policy import format_dkk
from .serving import CLIENT_TIMEOUT, add_tls_args, enable_tls, health, make_server
from .sqlite_store import build_proxy

COOKIE = "poolicy_session"
STATUS = {"pending": ("Venter", "#b26b00"), "approved": ("Godkendt", "#1e7d32"), "rejected": ("Afvist", "#8a1c12"),
          "expired": ("Udløbet", "#666"), "blocked_on_recheck": ("Blokeret ved genkontrol", "#8a1c12")}
MESSAGES = {"approved": "Godkendt og udført.",
            "partial": "Din godkendelse er registreret. En anden godkender skal også godkende, før noget sker.", "rejected": "Afvist.", "csrf": "Siden var forældet. Prøv igen.",
            "denied": "Handlingen blev ikke udført."}

e = html.escape


def _fmt_time(ts: float) -> str:
    return time.strftime("%d-%m %H:%M", time.localtime(ts))


def ticket_details(t: Ticket) -> list[tuple[str, str]]:
    p, a = t.plan, t.args
    if "_tool" in a:
        rows = [("Handling", a["_tool"])]
        rows += [(k.replace("_", " ").capitalize(), str(v)) for k, v in p.items()
                 if k not in ("summary", "public_summary", "tool", "policy_version") and v not in (None, "")]
        rows.append(("Argumenter", json.dumps({k: v for k, v in a.items() if k != "_tool"}, ensure_ascii=False)))
        return rows
    return [("Handling", "Refusion"), ("Beløb", format_dkk(int(a.get("amount_ore", 0)))),
            ("Ordre", f"{a.get('order_id')} (total {p.get('order_total', '?')}, allerede refunderet "
                      f"{p.get('already_refunded', '?')})"),
            ("Til", f"{p.get('payment_method', '?')} · {p.get('customer_name', '?')} ({p.get('customer_id', '?')})"),
            ("Begrundelse", str(a.get("reason", "")))]


def page(title: str, body: str, user: str | None = None, csrf: str | None = None) -> str:
    top = ""
    if user:
        top = (f'<form method="post" action="/logout" class="who">{e(user)} · '
               f'<input type="hidden" name="csrf" value="{e(csrf or "")}"><button class="link">Log ud</button></form>')
    return f"""<!DOCTYPE html><html lang="da"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>{e(title)} · poolicy</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a}}
h1{{font-size:1.4rem}} h2{{font-size:1.1rem;margin-top:2rem}}
.card{{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:1rem 0}}
.row{{display:grid;grid-template-columns:10rem 1fr;gap:.2rem 1rem}} .row dt{{color:#555}} .row dd{{margin:0;word-break:break-word}}
.actions{{display:flex;gap:.5rem;margin-top:1rem;align-items:center;flex-wrap:wrap}}
button{{font:inherit;padding:.45rem 1rem;border-radius:6px;border:1px solid #1a1a1a;background:#fff;cursor:pointer}}
button.ok{{background:#1e7d32;border-color:#1e7d32;color:#fff}} button.no{{border-color:#8a1c12;color:#8a1c12}}
button.link{{border:0;padding:0;text-decoration:underline;background:none}}
input{{font:inherit;padding:.45rem;border:1px solid #bbb;border-radius:6px}}
label{{display:block;margin-top:1rem;font-weight:600}} .login input{{width:100%;box-sizing:border-box}}
.badge{{font-size:.8rem;font-weight:600;padding:.1rem .5rem;border-radius:99px;color:#fff}}
.msg{{background:#eef6ee;padding:.6rem;border-radius:6px}} .err{{background:#fdecea;color:#8a1c12;padding:.6rem;border-radius:6px}}
table{{border-collapse:collapse;width:100%}} td,th{{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #eee}}
.who{{float:right;color:#555}} .muted{{color:#666;font-size:.9rem}}
</style></head><body>{top}<h1>{e(title)}</h1>{body}</body></html>"""


class Dashboard:
    def __init__(self, db_path: str, *, public_url: str, policy_path: str | None = None):
        self.proxy, self.cases = build_proxy(db_path, policy_path=policy_path)
        self.auth = AuthStore(self.proxy.db)
        self.public_url = public_url.rstrip("/")
        self.secure = self.public_url.startswith("https://")

    def user(self, cookies: dict[str, str]) -> tuple[str, str] | None:
        sid = cookies.get(COOKIE)
        s = self.auth.web_session(sid) if sid else None
        if s and self.auth.has_role(s[0], "approver"):
            return s
        return None

    def login(self, form: dict[str, str]) -> tuple[str | None, str]:
        user = form.get("username", "").strip()
        if self.auth.locked_out(user):
            self.proxy.audit.append("dashboard_login_locked_out", username=user)
            return None, "For mange forsøg. Vent 15 minutter."
        if not self.auth.login(user, form.get("password", "")) or not self.auth.has_role(user, "approver"):
            self.proxy.audit.append("dashboard_login_failed", username=user)
            return None, "Forkert brugernavn eller adgangskode, eller du er ikke godkender."
        sid, _ = self.auth.start_web_session(user)
        self.proxy.audit.append("dashboard_login", username=user)
        return sid, ""

    def decide(self, user: str, ticket_id: str, action: str, note: str) -> str:
        ticket = self.proxy.queue.get(ticket_id)
        if ticket is None:
            return "denied"
        approver = Approver(user, "human")
        if action == "approve":
            result = self.proxy.approve(ticket_id, approver, self.cases.load(self.proxy, ticket.case_id))
        else:
            result = self.proxy.reject(ticket_id, approver, note[:500])
        if result.get("status") == "executed":
            return "approved"
        if result.get("code") == "SECOND_APPROVAL_REQUIRED":
            return "partial"
        if result.get("status") == "rejected":
            return "rejected"
        return "denied:" + str(result.get("code", ""))

    def home(self, user: str, csrf: str, msg: str = "") -> str:
        pending = self.proxy.queue.pending(self.proxy.clock())
        body = ""
        if msg:
            code = msg.partition(":")[2]
            text = MESSAGES.get(msg.partition(":")[0], "")
            css = "err" if msg.startswith(("denied", "csrf")) else "msg"
            body += f'<p class="{css}">{e(text)}{" Kode: " + e(code) if code else ""}</p>'
        body += f"<h2>Venter på godkendelse ({len(pending)})</h2>"
        if not pending:
            body += '<p class="muted">Ingen sager venter.</p>'
        for t in pending:
            own = t.requested_by.endswith("@" + user)
            rows = "".join(f"<dt>{e(k)}</dt><dd>{e(v)}</dd>" for k, v in ticket_details(t))
            rows += f"<dt>Anmodet af</dt><dd>{e(t.requested_by)} · {_fmt_time(t.created_at)}</dd>"
            rows += f"<dt>Udløber</dt><dd>{_fmt_time(t.expires_at)}</dd>"
            need = self.proxy.required_approvals(t)
            if need > 1:
                so_far = ", ".join(t.approvals) or "ingen endnu"
                rows += f"<dt>Fire øjne</dt><dd>Kræver {need} godkendere · godkendt af: {e(so_far)}</dd>"
            mine = user in t.approvals
            actions = ('<p class="muted">Din egen agent bad om denne handling, så en anden skal godkende den.</p>' if own else
                       '<p class="muted">Du har godkendt. En anden godkender skal også godkende.</p>' if mine else
                       f'<form method="post" action="/tickets/{e(t.id)}/approve" class="actions">'
                       f'<input type="hidden" name="csrf" value="{e(csrf)}"><button class="ok">Godkend</button></form>'
                       f'<form method="post" action="/tickets/{e(t.id)}/reject" class="actions">'
                       f'<input type="hidden" name="csrf" value="{e(csrf)}">'
                       f'<input name="note" placeholder="Begrundelse (valgfri)" maxlength="500">'
                       f'<button class="no">Afvis</button></form>')
            body += f'<div class="card"><b>{e(t.id)}</b> · sag {e(t.case_id)}<dl class="row">{rows}</dl>{actions}</div>'

        recent = self.proxy.db.execute(
            "SELECT id FROM tickets WHERE status != 'pending' ORDER BY seq DESC LIMIT 25").fetchall()
        body += "<h2>Seneste afgørelser</h2>"
        if recent:
            body += "<table><tr><th>Sag</th><th>Handling</th><th>Status</th><th>Af</th></tr>"
            for r in recent:
                t = self.proxy.queue.get(r["id"])
                label, color = STATUS.get(t.status, (t.status, "#666"))
                what = ticket_details(t)[1][1] if "_tool" not in t.args else t.args["_tool"]
                body += (f"<tr><td>{e(t.id)} · {e(t.case_id)}</td><td>{e(what)}</td>"
                         f'<td><span class="badge" style="background:{color}">{e(label)}</span></td>'
                         f"<td>{e(t.decided_by or '–')}</td></tr>")
            body += "</table>"
        else:
            body += '<p class="muted">Ingen endnu.</p>'
        ok = self.proxy.audit.verify()
        body += (f'<p class="muted">Audit-log: {"intakt" if ok else "<b>BRUDT</b>"}, '
                 f'{len(self.proxy.audit.entries())} hændelser. Policy {e(self.proxy.policy.version)}.</p>')
        return page("Godkendelser", body, user, csrf)


def login_page(error: str = "") -> str:
    err = f'<p class="err">{e(error)}</p>' if error else ""
    return page("Log ind", f"""{err}<form method="post" action="/login" class="login" style="max-width:24rem">
<label for="u">Brugernavn</label><input id="u" name="username" autocomplete="username" required>
<label for="p">Adgangskode</label><input id="p" name="password" type="password" autocomplete="current-password" required>
<p><button class="ok" type="submit">Log ind</button></p></form>
<p class="muted">Kun for godkendere. Alle handlinger logges.</p>""")


def make_handler(app: Dashboard):
    origin = urllib.parse.urlsplit(app.public_url)
    own_origin = f"{origin.scheme}://{origin.netloc}"

    class Handler(BaseHTTPRequestHandler):
        server_version = "poolicy"
        sys_version = ""

        def _cookies(self) -> dict[str, str]:
            out = {}
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k:
                    out[k] = v
            return out

        def _send(self, code: int, body: str = "", headers: dict[str, str] | None = None):
            data = body.encode()
            self.send_response(code)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)

        def _redirect(self, to: str, cookie: str | None = None):
            h = {"Location": to}
            if cookie is not None:
                h["Set-Cookie"] = cookie
            self._send(303, "", h)

        def _cookie(self, sid: str, max_age: int) -> str:
            return (f"{COOKIE}={sid}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
                    + ("; Secure" if app.secure else ""))

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if path == "/healthz":
                code, body = health(app.proxy.db)
                return self._send(code, body["status"])
            if path == "/login":
                return self._send(200, login_page())
            if path != "/":
                return self._send(404, page("Ikke fundet", ""))
            s = app.user(self._cookies())
            if s is None:
                return self._redirect("/login")
            msg = urllib.parse.parse_qs(query).get("msg", [""])[0]
            return self._send(200, app.home(s[0], s[1], msg))

        def do_POST(self):
            o = self.headers.get("Origin")
            if o is not None and o != own_origin:
                app.proxy.audit.append("origin_rejected", origin=o[:200])
                return self._send(403, page("Afvist", "<p>Forkert oprindelse.</p>"))
            n = min(int(self.headers.get("Content-Length") or 0), 20_000)
            form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace")).items()}
            path = self.path.partition("?")[0]
            try:
                if path == "/login":
                    sid, err = app.login(form)
                    if sid is None:
                        return self._send(401, login_page(err))
                    return self._redirect("/", self._cookie(sid, 8 * 3600))
                s = app.user(self._cookies())
                if s is None:
                    return self._redirect("/login")
                user, csrf = s
                if not hmac.compare_digest(form.get("csrf", ""), csrf):
                    return self._redirect("/?msg=csrf")
                if path == "/logout":
                    app.auth.end_web_session(self._cookies().get(COOKIE, ""))
                    return self._redirect("/login", self._cookie("", 0))
                parts = path.strip("/").split("/")
                if len(parts) == 3 and parts[0] == "tickets" and parts[2] in ("approve", "reject"):
                    result = app.decide(user, parts[1], parts[2], form.get("note", ""))
                    return self._redirect("/?msg=" + urllib.parse.quote(result))
            except Exception as exc:     # fail closed
                print(f"fejl: {type(exc).__name__}: {exc}", file=sys.stderr)
                return self._send(500, page("Fejl", "<p>Noget gik galt. Intet er udført.</p>"))
            return self._send(404, page("Ikke fundet", ""))

        def log_message(self, fmt, *args):
            print(f"{self.command} {self.path.partition('?')[0]} -> {args[1] if len(args) > 1 else ''}", file=sys.stderr)

    return Handler


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="poolicy: web-dashboard til godkendelser")
    ap.add_argument("--db", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8766)
    ap.add_argument("--public-url", help="fx https://godkend.firma.dk (standard: http://host:port)")
    ap.add_argument("--policy")
    add_tls_args(ap)
    a = ap.parse_args(argv)
    public = a.public_url or f"{'https' if a.tls_cert else 'http'}://{a.host}:{a.port}"
    app = Dashboard(a.db, public_url=public, policy_path=a.policy)
    handler = make_handler(app)
    handler.timeout = CLIENT_TIMEOUT
    server = make_server((a.host, a.port), handler, db=app.proxy.db)
    enable_tls(server, a.tls_cert, a.tls_key)
    print(f"poolicy dashboard: {public}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
