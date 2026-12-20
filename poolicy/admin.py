"""The human side of the barrier: create data and cases, see the queue, approve or reject.

    python3 -m poolicy.admin --db poolicy.db init --sample
    python3 -m poolicy.admin --db poolicy.db import-orders orders.json
    python3 -m poolicy.admin --db poolicy.db open-case CASE-1 --customer CUST-9 --orders ORD-101 --message "..."
    python3 -m poolicy.admin --db poolicy.db pending
    python3 -m poolicy.admin --db poolicy.db approve APR-0001 --by alice
    python3 -m poolicy.admin --db poolicy.db reject APR-0001 --by alice --note "..."
    python3 -m poolicy.admin --db poolicy.db verify-audit

Run by a human in a terminal, never by the agent. Shows raw values (names, payment methods),
because the approver must see what is being approved.
"""

from __future__ import annotations

import argparse
import getpass
import json
import sys
import time
from dataclasses import fields

from .approvals import Approver
from .auth import AuthStore
from .policy import format_dkk
from .proxy import OrderRecord
from .sqlite_store import build_proxy

SAMPLE_ORDERS = [   # made-up data
    OrderRecord("ORD-101", "CUST-9", "Anna Jensen", "anna@example.dk", "Visa ****4242", total_ore=50_000),
    OrderRecord("ORD-102", "CUST-42", "Bo Nielsen", "bo@example.dk", "MobilePay ****1188", total_ore=1_200_000),
    OrderRecord("ORD-104", "CUST-9", "Anna Jensen", "anna@example.dk", "Visa ****4242", total_ore=600_000),
]


def _print_ticket(t) -> None:
    plan = t.plan
    if "_tool" in t.args:
        print(f"{t.id}  case {t.case_id}  status {t.status}  ({t.args['_tool']})")
        print(f"   {plan.get('summary') or plan.get('public_summary', '')}")
        print(f"   requested by {t.requested_by}, expires {time.strftime('%Y-%m-%d %H:%M', time.localtime(t.expires_at))}")
        return
    print(f"{t.id}  case {t.case_id}  status {t.status}")
    print(f"   order {t.args.get('order_id')}: {format_dkk(t.args.get('amount_ore', 0))}"
          f"  -> {plan.get('payment_method', '?')} ({plan.get('customer_name', '?')})")
    print(f"   reason: {t.args.get('reason', '')}")
    if t.approvals:
        print(f"   approved so far by: {', '.join(t.approvals)} (needs two)")
    print(f"   requested by {t.requested_by}, expires {time.strftime('%Y-%m-%d %H:%M', time.localtime(t.expires_at))}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="poolicy: data, cases and approvals (for humans only)")
    ap.add_argument("--db", required=True)
    ap.add_argument("--policy")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init"); p.add_argument("--sample", action="store_true", help="insert made-up orders")
    p = sub.add_parser("import-orders"); p.add_argument("file", help="JSON list of orders")
    p = sub.add_parser("open-case")
    p.add_argument("case_id"); p.add_argument("--customer", required=True)
    p.add_argument("--orders", nargs="*", default=[]); p.add_argument("--message", default="")
    p.add_argument("--scope", action="append", default=[], metavar="KEY=VALUE",
                   help="the case's limits for connectors, e.g. mail_folder=INBOX or economic_customer=1001")
    p = sub.add_parser("open-reminder-case", help="open a case with every customer that has an overdue invoice")
    p.add_argument("case_id"); p.add_argument("--exclude", action="append", default=[], metavar="CUSTOMER",
                                              help="leave this customer out (repeatable)")
    p.add_argument("--message", default="Draft payment reminders for the overdue invoices.")
    sub.add_parser("pending")
    for name in ("approve", "reject"):
        p = sub.add_parser(name); p.add_argument("ticket_id"); p.add_argument("--by", required=True)
        if name == "reject":
            p.add_argument("--note", default="")
    sub.add_parser("verify-audit")
    p = sub.add_parser("add-user", help="create or reset a user for HTTP sign-in")
    p.add_argument("username"); p.add_argument("--password-stdin", action="store_true")
    p = sub.add_parser("disable-user"); p.add_argument("username")
    p = sub.add_parser("grant", help="give a user access to a case"); p.add_argument("username"); p.add_argument("case_id")
    p = sub.add_parser("issue-token", help="API token for e.g. Claude Code or Codex")
    p.add_argument("--user", required=True); p.add_argument("--case", required=True)
    p.add_argument("--label", default="api"); p.add_argument("--days", type=int, default=30)
    p = sub.add_parser("revoke-tokens"); p.add_argument("username")
    p = sub.add_parser("grant-role", help="e.g. approver: may approve in the web dashboard")
    p.add_argument("username"); p.add_argument("role")
    sub.add_parser("list-tokens")
    p = sub.add_parser("backup", help="safe copy of the database and audit log while the servers run")
    p.add_argument("--out", required=True); p.add_argument("--keep", type=int, default=14)
    sub.add_parser("gen-key", help="new key for encrypting the database (POOLICY_DB_KEY)")
    sub.add_parser("encrypt-db", help="encrypt all sensitive fields with the current key (also after a key change)")
    p = sub.add_parser("doctor", help="check the production setup")
    p.add_argument("--public-url", action="append", default=[],
                   help="addresses users use (default: $POOLICY_MCP_URL and $POOLICY_DASHBOARD_URL)")
    a = ap.parse_args(argv)

    if a.cmd == "gen-key":
        from .crypto import new_key
        print(new_key())
        return 0
    from .crypto import CipherError
    try:
        proxy, cases = build_proxy(a.db, policy_path=a.policy)
    except CipherError as e:
        raise SystemExit(f"Error: {e}") from None
    try:
        return _run(a, proxy, cases)
    except CipherError as e:
        raise SystemExit(f"Error: {e}") from None
    finally:
        proxy.db.close()


def _run(a, proxy, cases) -> int:
    orders = proxy.orders

    if a.cmd == "init":
        if a.sample:
            for o in SAMPLE_ORDERS:
                orders.add(o)
        print(f"Database ready: {a.db}" + (f" ({len(SAMPLE_ORDERS)} sample orders)" if a.sample else ""))
    elif a.cmd == "import-orders":
        names = {f.name for f in fields(OrderRecord)}
        rows = json.loads(open(a.file, encoding="utf-8").read())
        for r in rows:
            if not isinstance(r.get("total_ore"), int):
                raise SystemExit(f"total_ore must be an integer in øre: {r.get('order_id')}")
            orders.add(OrderRecord(**{k: v for k, v in r.items() if k in names}))
        print(f"Imported {len(rows)} orders.")
    elif a.cmd == "open-case":
        missing = [o for o in a.orders if orders.get(o) is None]
        if missing:
            raise SystemExit(f"Unknown orders: {missing}")
        scopes: dict[str, list[str]] = {}
        for item in a.scope:
            k, sep, v = item.partition("=")
            if not sep or not k or not v:
                raise SystemExit(f"--scope must have the form key=value: {item}")
            scopes.setdefault(k, []).append(v)
        cases.create(a.case_id, a.customer, a.orders, a.message, scopes)
        print(f"Case {a.case_id} created. Start the agent with --case {a.case_id}.")
    elif a.cmd == "open-reminder-case":
        found = [c for c, _ in proxy._connector_tools.values() if c.name == "reminders"]
        if not found:
            raise SystemExit("The reminders connector is not set up in the config file.")
        rem = found[0]
        customers = [c for c in rem.customers_with_overdue() if c not in set(a.exclude)]
        if not customers:
            print("No customers have invoices that are overdue enough. No case created.")
            return 0
        cases.create(a.case_id, "-", [], a.message, {rem.scope_key: customers})
        print(f"Case {a.case_id} created with {len(customers)} customer(s) ({rem.scope_key}): {', '.join(customers)}.")
        print("Remove a customer with --exclude when opening the case. Start the agent with "
              f"--case {a.case_id}. Reminders are only saved as drafts.")
    elif a.cmd == "pending":
        tickets = proxy.queue.pending(proxy.clock())
        print("Nothing is waiting." if not tickets else f"{len(tickets)} ticket(s) waiting:")
        for t in tickets:
            _print_ticket(t)
    elif a.cmd in ("approve", "reject"):
        ticket = proxy.queue.get(a.ticket_id)
        if ticket is None:
            raise SystemExit(f"Unknown ticket: {a.ticket_id}")
        approver = Approver(a.by, "human")
        if a.cmd == "approve":
            case = cases.load(proxy, ticket.case_id)
            result = proxy.approve(a.ticket_id, approver, case)
        else:
            result = proxy.reject(a.ticket_id, approver, a.note)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        ok = result.get("status") in ("executed", "rejected") or result.get("code") == "SECOND_APPROVAL_REQUIRED"
        return 0 if ok else 1
    elif a.cmd in ("add-user", "disable-user", "grant", "issue-token", "revoke-tokens", "list-tokens", "grant-role"):
        return _users(a, proxy)
    elif a.cmd == "backup":
        from .ops import backup
        if not proxy.audit.verify():
            print("Warning: the audit log is broken. The copy is taken anyway, so it can be investigated.", file=sys.stderr)
        target = backup(a.db, proxy.audit.path, a.out, keep=a.keep)
        print(f"Backup: {target}")
    elif a.cmd == "encrypt-db":
        from .crypto import CipherError, rewrite_all
        try:
            n = rewrite_all(proxy.db, proxy.cipher)
        except CipherError as e:
            raise SystemExit(f"Error: {e}") from None
        proxy.audit.append("database_encrypted", fields=n, key_id=proxy.cipher.kid)
        print(f"{n} fields encrypted with key {proxy.cipher.kid}.")
        print("Older backups are still unencrypted or use the old key. Delete them once a new backup has been taken.")
    elif a.cmd == "doctor":
        import os
        from .ops import doctor
        urls = a.public_url or [u for u in (os.environ.get("POOLICY_MCP_URL"), os.environ.get("POOLICY_DASHBOARD_URL")) if u]
        results = doctor(proxy, a.db, proxy.audit.path, urls)
        for ok, msg in results:
            print(("  ok    " if ok else "  FAIL  ") + msg)
        bad = sum(1 for ok, _ in results if not ok)
        print(f"\n{bad} problem(s)." if bad else "\nEverything looks fine.")
        return 1 if bad else 0
    elif a.cmd == "verify-audit":
        ok = proxy.audit.verify()
        print(f"Audit log {'intact' if ok else 'BROKEN'}: {len(proxy.audit.entries())} events.")
        return 0 if ok else 1
    return 0



def _users(a, proxy) -> int:
    auth = AuthStore(proxy.db)
    if a.cmd == "add-user":
        pw = sys.stdin.readline().rstrip("\n") if a.password_stdin else getpass.getpass("Password (at least 12 characters): ")
        try:
            auth.add_user(a.username, pw)
        except ValueError as e:
            raise SystemExit(str(e))
        proxy.audit.append("user_saved", username=a.username)
        print(f"User {a.username} saved.")
    elif a.cmd == "disable-user":
        auth.disable_user(a.username)
        proxy.audit.append("user_disabled", username=a.username)
        print(f"User {a.username} disabled, and all tokens revoked.")
    elif a.cmd == "grant":
        auth.grant(a.username, a.case_id)
        proxy.audit.append("case_access_granted", username=a.username, case_id=a.case_id)
        print(f"{a.username} now has access to {a.case_id}.")
    elif a.cmd == "issue-token":
        try:
            token = auth.issue_api_token(a.user, a.case, a.label, a.days)
        except ValueError as e:
            raise SystemExit(str(e))
        proxy.audit.append("api_token_issued", username=a.user, case_id=a.case, label=a.label, days=a.days)
        print(token)
        print(f"Valid for {a.days} days for {a.user} on {a.case}. Shown only now; store it somewhere safe.", file=sys.stderr)
    elif a.cmd == "revoke-tokens":
        n = auth.revoke(username=a.username)
        proxy.audit.append("tokens_revoked", username=a.username, count=n)
        print(f"{n} token(s) revoked for {a.username}.")
    elif a.cmd == "grant-role":
        try:
            auth.add_role(a.username, a.role)
        except ValueError as e:
            raise SystemExit(str(e))
        proxy.audit.append("role_granted", username=a.username, role=a.role)
        print(f"{a.username} now has the role {a.role}.")
    elif a.cmd == "list-tokens":
        for t in auth.list_tokens():
            exp = time.strftime("%Y-%m-%d %H:%M", time.localtime(t["expires_at"]))
            print(f"{t['token_hash']}…  {t['kind']:6}  {t['username']:12} {t['case_id']:10} {t['label'] or t['client_id'] or ''}  expires {exp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
