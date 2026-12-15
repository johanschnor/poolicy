"""Menneskets side af barrieren: opret data og sager, se køen, godkend eller afvis.

    python3 -m poolicy.admin --db poolicy.db init --sample
    python3 -m poolicy.admin --db poolicy.db import-orders orders.json
    python3 -m poolicy.admin --db poolicy.db open-case CASE-1 --customer CUST-9 --orders ORD-101 --message "..."
    python3 -m poolicy.admin --db poolicy.db pending
    python3 -m poolicy.admin --db poolicy.db approve APR-0001 --by alice
    python3 -m poolicy.admin --db poolicy.db reject APR-0001 --by alice --note "..."
    python3 -m poolicy.admin --db poolicy.db verify-audit

Køres af et menneske i en terminal, aldrig af agenten. Viser rå værdier (navne, betalingsmidler),
fordi godkenderen skal se, hvad der godkendes.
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

SAMPLE_ORDERS = [   # opdigtede data
    OrderRecord("ORD-101", "CUST-9", "Anna Jensen", "anna@example.dk", "Visa ****4242", total_ore=50_000),
    OrderRecord("ORD-102", "CUST-42", "Bo Nielsen", "bo@example.dk", "MobilePay ****1188", total_ore=1_200_000),
    OrderRecord("ORD-104", "CUST-9", "Anna Jensen", "anna@example.dk", "Visa ****4242", total_ore=600_000),
]


def _print_ticket(t) -> None:
    plan = t.plan
    if "_tool" in t.args:
        print(f"{t.id}  sag {t.case_id}  status {t.status}  ({t.args['_tool']})")
        print(f"   {plan.get('summary') or plan.get('public_summary', '')}")
        print(f"   anmodet af {t.requested_by}, udløber {time.strftime('%Y-%m-%d %H:%M', time.localtime(t.expires_at))}")
        return
    print(f"{t.id}  sag {t.case_id}  status {t.status}")
    print(f"   ordre {t.args.get('order_id')}: {format_dkk(t.args.get('amount_ore', 0))}"
          f"  -> {plan.get('payment_method', '?')} ({plan.get('customer_name', '?')})")
    print(f"   begrundelse: {t.args.get('reason', '')}")
    if t.approvals:
        print(f"   godkendt indtil nu af: {', '.join(t.approvals)} (kræver to)")
    print(f"   anmodet af {t.requested_by}, udløber {time.strftime('%Y-%m-%d %H:%M', time.localtime(t.expires_at))}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="poolicy: data, sager og godkendelser (kun for mennesker)")
    ap.add_argument("--db", required=True)
    ap.add_argument("--policy")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init"); p.add_argument("--sample", action="store_true", help="indsæt opdigtede ordrer")
    p = sub.add_parser("import-orders"); p.add_argument("file", help="JSON-liste med ordrer")
    p = sub.add_parser("open-case")
    p.add_argument("case_id"); p.add_argument("--customer", required=True)
    p.add_argument("--orders", nargs="*", default=[]); p.add_argument("--message", default="")
    p.add_argument("--scope", action="append", default=[], metavar="NØGLE=VÆRDI",
                   help="sagens grænser for forbindelser, fx mail_folder=INBOX eller economic_customer=1001")
    sub.add_parser("pending")
    for name in ("approve", "reject"):
        p = sub.add_parser(name); p.add_argument("ticket_id"); p.add_argument("--by", required=True)
        if name == "reject":
            p.add_argument("--note", default="")
    sub.add_parser("verify-audit")
    p = sub.add_parser("add-user", help="opret eller nulstil en bruger til HTTP-login")
    p.add_argument("username"); p.add_argument("--password-stdin", action="store_true")
    p = sub.add_parser("disable-user"); p.add_argument("username")
    p = sub.add_parser("grant", help="giv en bruger adgang til en sag"); p.add_argument("username"); p.add_argument("case_id")
    p = sub.add_parser("issue-token", help="API-token til fx Claude Code eller Codex")
    p.add_argument("--user", required=True); p.add_argument("--case", required=True)
    p.add_argument("--label", default="api"); p.add_argument("--days", type=int, default=30)
    p = sub.add_parser("revoke-tokens"); p.add_argument("username")
    p = sub.add_parser("grant-role", help="fx approver: må godkende i web-dashboardet")
    p.add_argument("username"); p.add_argument("role")
    sub.add_parser("list-tokens")
    p = sub.add_parser("backup", help="sikker kopi af database og audit-log, mens serverne kører")
    p.add_argument("--out", required=True); p.add_argument("--keep", type=int, default=14)
    sub.add_parser("gen-key", help="ny nøgle til kryptering af databasen (POOLICY_DB_KEY)")
    sub.add_parser("encrypt-db", help="kryptér alle følsomme felter med den aktuelle nøgle (også efter nøgleskift)")
    p = sub.add_parser("doctor", help="tjek opsætningen til drift")
    p.add_argument("--public-url", action="append", default=[],
                   help="adresser, brugerne bruger (standard: $POOLICY_MCP_URL og $POOLICY_DASHBOARD_URL)")
    a = ap.parse_args(argv)

    if a.cmd == "gen-key":
        from .crypto import new_key
        print(new_key())
        return 0
    from .crypto import CipherError
    try:
        proxy, cases = build_proxy(a.db, policy_path=a.policy)
    except CipherError as e:
        raise SystemExit(f"Fejl: {e}") from None
    try:
        return _run(a, proxy, cases)
    except CipherError as e:
        raise SystemExit(f"Fejl: {e}") from None
    finally:
        proxy.db.close()


def _run(a, proxy, cases) -> int:
    orders = proxy.orders

    if a.cmd == "init":
        if a.sample:
            for o in SAMPLE_ORDERS:
                orders.add(o)
        print(f"Database klar: {a.db}" + (f" ({len(SAMPLE_ORDERS)} eksempelordrer)" if a.sample else ""))
    elif a.cmd == "import-orders":
        names = {f.name for f in fields(OrderRecord)}
        rows = json.loads(open(a.file, encoding="utf-8").read())
        for r in rows:
            if not isinstance(r.get("total_ore"), int):
                raise SystemExit(f"total_ore skal være et heltal i øre: {r.get('order_id')}")
            orders.add(OrderRecord(**{k: v for k, v in r.items() if k in names}))
        print(f"Importerede {len(rows)} ordrer.")
    elif a.cmd == "open-case":
        missing = [o for o in a.orders if orders.get(o) is None]
        if missing:
            raise SystemExit(f"Ukendte ordrer: {missing}")
        scopes: dict[str, list[str]] = {}
        for item in a.scope:
            k, sep, v = item.partition("=")
            if not sep or not k or not v:
                raise SystemExit(f"--scope skal have formen nøgle=værdi: {item}")
            scopes.setdefault(k, []).append(v)
        cases.create(a.case_id, a.customer, a.orders, a.message, scopes)
        print(f"Sag {a.case_id} oprettet. Start agenten med --case {a.case_id}.")
    elif a.cmd == "pending":
        tickets = proxy.queue.pending(proxy.clock())
        print("Ingen sager venter." if not tickets else f"{len(tickets)} sag(er) venter:")
        for t in tickets:
            _print_ticket(t)
    elif a.cmd in ("approve", "reject"):
        ticket = proxy.queue.get(a.ticket_id)
        if ticket is None:
            raise SystemExit(f"Ukendt sag: {a.ticket_id}")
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
            print("Advarsel: audit-loggen er brudt. Kopien tages alligevel, så den kan undersøges.", file=sys.stderr)
        target = backup(a.db, proxy.audit.path, a.out, keep=a.keep)
        print(f"Backup: {target}")
    elif a.cmd == "encrypt-db":
        from .crypto import CipherError, rewrite_all
        try:
            n = rewrite_all(proxy.db, proxy.cipher)
        except CipherError as e:
            raise SystemExit(f"Fejl: {e}") from None
        proxy.audit.append("database_encrypted", fields=n, key_id=proxy.cipher.kid)
        print(f"{n} felter krypteret med nøgle {proxy.cipher.kid}.")
        print("Ældre backups er stadig ukrypterede eller bruger den gamle nøgle. Slet dem, når en ny backup er taget.")
    elif a.cmd == "doctor":
        import os
        from .ops import doctor
        urls = a.public_url or [u for u in (os.environ.get("POOLICY_MCP_URL"), os.environ.get("POOLICY_DASHBOARD_URL")) if u]
        results = doctor(proxy, a.db, proxy.audit.path, urls)
        for ok, msg in results:
            print(("  ok   " if ok else "  FEJL ") + msg)
        bad = sum(1 for ok, _ in results if not ok)
        print(f"\n{bad} problem(er)." if bad else "\nAlt ser fint ud.")
        return 1 if bad else 0
    elif a.cmd == "verify-audit":
        ok = proxy.audit.verify()
        print(f"Audit-log {'intakt' if ok else 'BRUDT'}: {len(proxy.audit.entries())} hændelser.")
        return 0 if ok else 1
    return 0



def _users(a, proxy) -> int:
    auth = AuthStore(proxy.db)
    if a.cmd == "add-user":
        pw = sys.stdin.readline().rstrip("\n") if a.password_stdin else getpass.getpass("Adgangskode (min. 12 tegn): ")
        try:
            auth.add_user(a.username, pw)
        except ValueError as e:
            raise SystemExit(str(e))
        proxy.audit.append("user_saved", username=a.username)
        print(f"Bruger {a.username} gemt.")
    elif a.cmd == "disable-user":
        auth.disable_user(a.username)
        proxy.audit.append("user_disabled", username=a.username)
        print(f"Bruger {a.username} spærret, og alle tokens tilbagekaldt.")
    elif a.cmd == "grant":
        auth.grant(a.username, a.case_id)
        proxy.audit.append("case_access_granted", username=a.username, case_id=a.case_id)
        print(f"{a.username} har nu adgang til {a.case_id}.")
    elif a.cmd == "issue-token":
        try:
            token = auth.issue_api_token(a.user, a.case, a.label, a.days)
        except ValueError as e:
            raise SystemExit(str(e))
        proxy.audit.append("api_token_issued", username=a.user, case_id=a.case, label=a.label, days=a.days)
        print(token)
        print(f"Gælder {a.days} dage for {a.user} på {a.case}. Vises kun nu; gem det et sikkert sted.", file=sys.stderr)
    elif a.cmd == "revoke-tokens":
        n = auth.revoke(username=a.username)
        proxy.audit.append("tokens_revoked", username=a.username, count=n)
        print(f"{n} token(s) tilbagekaldt for {a.username}.")
    elif a.cmd == "grant-role":
        try:
            auth.add_role(a.username, a.role)
        except ValueError as e:
            raise SystemExit(str(e))
        proxy.audit.append("role_granted", username=a.username, role=a.role)
        print(f"{a.username} har nu rollen {a.role}.")
    elif a.cmd == "list-tokens":
        for t in auth.list_tokens():
            exp = time.strftime("%Y-%m-%d %H:%M", time.localtime(t["expires_at"]))
            print(f"{t['token_hash']}…  {t['kind']:6}  {t['username']:12} {t['case_id']:10} {t['label'] or t['client_id'] or ''}  udløber {exp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
