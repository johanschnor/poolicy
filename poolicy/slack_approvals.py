"""Approval in Slack: the queue is shown as messages with Approve and Reject buttons.

    SLACK_BOT_TOKEN=xoxb-... SLACK_SIGNING_SECRET=... \\
    python3 -m poolicy.slack_approvals --db ~/poolicy-data/poolicy.db --channel C0123 --approvers U01ABC U02DEF

One process:
  * Every few seconds (in its own thread): new tickets in the queue are posted to the channel, and
    messages for tickets decided elsewhere (terminal, dashboard, expired) are updated.
  * A small HTTP server receives button clicks from Slack (Interactivity Request URL).

Security:
  * Every click must be signed with the app's signing secret and be at most 5 minutes old.
  * Only Slack users on the --approvers list can approve. The approver is logged as slack:<user-id>
    or as the mapped poolicy username, and the proxy still refuses self-approval and re-evaluates
    the rules at approval.
  * The message shows the amount, order, customer ID and masked payment method, but not the name or email:
    Slack is a third party.
  * The Slack keys live only in this process, never in the agent's MCP configuration.
Stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable

from .approvals import Approver, Ticket
from .policy import format_dkk
from .serving import CLIENT_TIMEOUT, add_tls_args, enable_tls, make_server
from .sqlite_store import build_proxy

MAX_AGE_SECONDS = 300
STATUS_TEXT = {
    "pending": ":hourglass_flowing_sand: Awaiting approval",
    "approved": ":white_check_mark: Approved and executed",
    "rejected": ":x: Rejected",
    "expired": ":alarm_clock: Expired without a decision",
    "blocked_on_recheck": ":no_entry: Blocked on re-check",
}


# ---------- Slack Web API ----------

class SlackApi:
    def __init__(self, token: str, post: Callable[[str, dict, dict], dict] | None = None):
        self.token = token
        self._post = post or _http_post_json

    def call(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
        res = self._post(f"https://slack.com/api/{method}", payload,
                         {"Authorization": f"Bearer {self.token}"})
        if not res.get("ok"):
            raise RuntimeError(f"Slack {method} failed: {res.get('error')}")
        return res

    def respond(self, response_url: str, payload: dict[str, Any]) -> None:
        if response_url.startswith("https://hooks.slack.com/"):   # reply only to Slack itself
            self._post(response_url, payload, {})


def _http_post_json(url: str, payload: dict, headers: dict) -> dict:
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json; charset=utf-8", **headers})
    with urllib.request.urlopen(req, timeout=10) as r:
        body = r.read().decode() or "{}"
    try:
        return json.loads(body)
    except json.JSONDecodeError:
        return {"ok": body.strip() == "ok"}


def verify_signature(secret: str, timestamp: str, body: bytes, signature: str, now: float) -> bool:
    try:
        if abs(now - int(timestamp)) > MAX_AGE_SECONDS:
            return False
    except (TypeError, ValueError):
        return False
    base = b"v0:" + timestamp.encode() + b":" + body
    expected = "v0=" + hmac.new(secret.encode(), base, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature or "")


# ---------- Beskeder ----------

def _esc(text: str) -> str:
    """Slack mrkdwn: stops the agent's text from creating links, @channel etc."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")[:500]


def ticket_blocks(t: Ticket, note: str = "") -> list[dict[str, Any]]:
    if "_tool" in t.args:
        return _connector_blocks(t, note)
    p, a = t.plan, t.args
    expires = time.strftime("%Y-%m-%d %H:%M", time.localtime(t.expires_at))
    fields = [
        f"*Amount*\n{format_dkk(int(a.get('amount_ore', 0)))}",
        f"*Order*\n{_esc(a.get('order_id', '?'))} (total {_esc(p.get('order_total', '?'))})",
        f"*Customer*\n{_esc(p.get('customer_id', '?'))}",
        f"*To*\n{_esc(p.get('payment_method', '?'))}",
        f"*Already refunded*\n{_esc(p.get('already_refunded', '?'))}",
        f"*Case*\n{_esc(t.case_id)} · expires {expires}",
    ]
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": f"Refund for approval · {t.id}"}},
        {"type": "section", "fields": [{"type": "mrkdwn", "text": f} for f in fields]},
        {"type": "section", "text": {"type": "mrkdwn", "text": f"*The agent's reason*\n>{_esc(a.get('reason', ''))}"}},
    ]
    if t.status == "pending":
        blocks.append({"type": "actions", "block_id": "decision", "elements": [
            {"type": "button", "action_id": "approve", "style": "primary", "value": t.id,
             "text": {"type": "plain_text", "text": "Approve"},
             "confirm": {"title": {"type": "plain_text", "text": "Pay out?"},
                         "text": {"type": "mrkdwn",
                                  "text": f"{format_dkk(int(a.get('amount_ore', 0)))} to {_esc(p.get('payment_method', '?'))}."},
                         "confirm": {"type": "plain_text", "text": "Approve"},
                         "deny": {"type": "plain_text", "text": "Cancel"}}},
            {"type": "button", "action_id": "reject", "style": "danger", "value": t.id,
             "text": {"type": "plain_text", "text": "Reject"}},
        ]})
    blocks.append(_status_block(t, note))
    return blocks


def _who(ids: list[str]) -> str:
    return " and ".join(f"<@{i.removeprefix('slack:')}>" if i.startswith("slack:") else _esc(i) for i in ids)


def _status_block(t: Ticket, note: str) -> dict[str, Any]:
    status = STATUS_TEXT.get(t.status, t.status)
    if t.decided_by:
        status += " by " + _who(t.decided_by.split(", "))
    elif t.approvals:
        status += " · approved by " + _who(t.approvals) + ", one more approver needed"
    if note:
        status += f" · {_esc(note)}"
    return {"type": "context", "elements": [{"type": "mrkdwn", "text": status}]}


def _connector_blocks(t: Ticket, note: str) -> list[dict[str, Any]]:
    """The connector's public_summary is written without personal data; Slack only gets that."""
    expires = time.strftime("%Y-%m-%d %H:%M", time.localtime(t.expires_at))
    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": f"For approval · {t.id}"}},
        {"type": "section", "fields": [
            {"type": "mrkdwn", "text": f"*Action*\n{_esc(t.args['_tool'])}"},
            {"type": "mrkdwn", "text": f"*Case*\n{_esc(t.case_id)} · expires {expires}"}]},
        {"type": "section", "text": {"type": "mrkdwn", "text": _esc(t.plan.get("public_summary") or
                                                                    "See the details in the poolicy dashboard.")}},
    ]
    if t.status == "pending":
        blocks.append({"type": "actions", "block_id": "decision", "elements": [
            {"type": "button", "action_id": "approve", "style": "primary", "value": t.id,
             "text": {"type": "plain_text", "text": "Approve"},
             "confirm": {"title": {"type": "plain_text", "text": "Approve?"},
                         "text": {"type": "mrkdwn", "text": _esc(t.plan.get("public_summary") or t.args["_tool"])},
                         "confirm": {"type": "plain_text", "text": "Approve"},
                         "deny": {"type": "plain_text", "text": "Cancel"}}},
            {"type": "button", "action_id": "reject", "style": "danger", "value": t.id,
             "text": {"type": "plain_text", "text": "Reject"}}]})
    blocks.append(_status_block(t, note))
    return blocks


# ---------- Tjenesten ----------

class SlackApprovals:
    def __init__(self, proxy, cases, api: SlackApi, *, channel: str, approvers: set[str], signing_secret: str,
                 clock: Callable[[], float] = time.time):
        self.proxy, self.cases, self.api = proxy, cases, api
        # Slack ID -> poolicy username (or None). With a username the approval counts as that
        # user: you cannot approve your own agent's action, and it counts as a named pair of eyes.
        self.approvers: dict[str, str | None] = (dict(approvers) if isinstance(approvers, dict)
                                                 else {a: None for a in approvers})
        self.channel, self.secret, self.clock = channel, signing_secret, clock
        self.db = proxy.db
        self.db.execute("CREATE TABLE IF NOT EXISTS slack_messages (ticket_id TEXT PRIMARY KEY, channel TEXT, "
                        "ts TEXT, shown_status TEXT)")

    # The queue -> Slack

    def sync(self) -> None:
        self.proxy.queue.pending(self.clock())          # marks expired tickets
        posted = {r["ticket_id"]: r for r in self.db.execute("SELECT * FROM slack_messages")}
        for row in self.db.execute("SELECT id FROM tickets ORDER BY seq").fetchall():
            t = self.proxy.queue.get(row["id"])
            msg = posted.get(t.id)
            if msg is None:
                if t.status != "pending":
                    continue                            # decided before Slack saw it
                res = self.api.call("chat.postMessage", {"channel": self.channel, "blocks": ticket_blocks(t),
                                                         "text": f"Refund for approval: {t.id}"})
                self.db.execute("INSERT INTO slack_messages VALUES (?,?,?,?)", (t.id, res["channel"], res["ts"], t.status))
                self.proxy.audit.append("slack_posted", ticket_id=t.id)
            elif msg["shown_status"] != t.status:
                self._update(t, msg["channel"], msg["ts"])

    def _update(self, t: Ticket, channel: str, ts: str, note: str = "") -> None:
        self.api.call("chat.update", {"channel": channel, "ts": ts, "blocks": ticket_blocks(t, note),
                                      "text": f"{t.id}: {STATUS_TEXT.get(t.status, t.status)}"})
        self.db.execute("UPDATE slack_messages SET shown_status=? WHERE ticket_id=?", (t.status, t.id))

    # Slack -> proxyen

    def handle_interaction(self, headers: dict[str, str], body: bytes) -> tuple[int, str]:
        h = {k.lower(): v for k, v in headers.items()}
        if not verify_signature(self.secret, h.get("x-slack-request-timestamp", ""), body,
                                h.get("x-slack-signature", ""), self.clock()):
            self.proxy.audit.append("slack_rejected_signature")
            return 401, "invalid signature"
        try:
            payload = json.loads(urllib.parse.parse_qs(body.decode())["payload"][0])
            action = payload["actions"][0]
            user = payload["user"]["id"]
            ticket_id = action["value"]
            kind = action["action_id"]
        except (KeyError, IndexError, ValueError):
            return 400, "bad payload"
        if kind not in ("approve", "reject"):
            return 200, ""

        if user not in self.approvers:
            self.proxy.audit.append("approval_denied", ticket_id=ticket_id, approver=f"slack:{user}",
                                    code="NOT_AN_APPROVER")
            self.api.respond(payload.get("response_url", ""), {
                "response_type": "ephemeral", "replace_original": False,
                "text": "You are not on the list of approvers. Nothing happened."})
            return 200, ""

        approver = Approver(self.approvers[user] or f"slack:{user}", "human")
        ticket = self.proxy.queue.get(ticket_id)
        if ticket is None:
            return 200, ""
        if kind == "approve":
            result = self.proxy.approve(ticket_id, approver, self.cases.load(self.proxy, ticket.case_id))
        else:
            result = self.proxy.reject(ticket_id, approver, "rejected in Slack")

        note = ("" if result.get("status") in ("executed", "rejected") else
                result.get("message", "") if result.get("code") == "SECOND_APPROVAL_REQUIRED" else
                f"{result.get('code')}: {result.get('message')}")
        msg = self.db.execute("SELECT * FROM slack_messages WHERE ticket_id=?", (ticket_id,)).fetchone()
        channel = msg["channel"] if msg else payload.get("channel", {}).get("id", self.channel)
        ts = msg["ts"] if msg else payload.get("container", {}).get("message_ts", "")
        if ts:
            try:     # the decision is made; a Slack error must not look as if it was not
                self._update(self.proxy.queue.get(ticket_id), channel, ts, note)
            except Exception as exc:
                print(f"could not update the Slack message: {exc}", file=sys.stderr)
        return 200, ""


def serve(app: SlackApprovals, host: str, port: int, sync_every: float = 3.0,
          tls: tuple[str | None, str | None] = (None, None)) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            if self.path != "/slack/interactions":
                self.send_error(404)
                return
            body = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 100_000))
            try:
                code, text = app.handle_interaction(dict(self.headers), body)
            except Exception as exc:             # fail closed: nothing executed, Slack gets an error
                print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
                code, text = 500, "error"
            self.send_response(code)
            self.end_headers()
            self.wfile.write(text.encode())

        def log_message(self, *args):
            pass

    Handler.timeout = CLIENT_TIMEOUT
    server = make_server((host, port), Handler, db=app.proxy.db)
    scheme = "https" if enable_tls(server, *tls) else "http"
    print(f"Listening on {scheme}://{host}:{port}/slack/interactions · syncing the queue every {sync_every:g} seconds")

    def sync_loop() -> None:     # in its own thread, so clicks from Slack are answered while the queue syncs
        while True:
            try:
                app.sync()
            except Exception as exc:
                print(f"sync failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            time.sleep(sync_every)

    threading.Thread(target=sync_loop, name="slack-sync", daemon=True).start()
    server.serve_forever()

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="poolicy: approvals in Slack")
    ap.add_argument("--db", required=True)
    ap.add_argument("--channel", required=True, help="Channel ID, e.g. C0123ABCD")
    ap.add_argument("--approvers", required=True, nargs="+",
                    help="Slack user IDs that may approve. Write U0123=anna to link the ID to "
                         "the poolicy user anna; this is required for four-eyes tickets")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=3000)
    ap.add_argument("--policy")
    add_tls_args(ap)
    a = ap.parse_args(argv)
    token, secret = os.environ.get("SLACK_BOT_TOKEN"), os.environ.get("SLACK_SIGNING_SECRET")
    if not token or not secret:
        raise SystemExit("Set SLACK_BOT_TOKEN and SLACK_SIGNING_SECRET in this terminal first.")
    proxy, cases = build_proxy(a.db, policy_path=a.policy)
    app = SlackApprovals(proxy, cases, SlackApi(token), channel=a.channel, approvers=dict((x.split("=", 1) + [None])[:2] for x in a.approvers),
                         signing_secret=secret)
    try:
        serve(app, a.host, a.port, tls=(a.tls_cert, a.tls_key))
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
