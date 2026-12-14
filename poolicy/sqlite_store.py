"""Varig tilstand i én SQLite-fil, delt mellem MCP-serveren og godkendelses-CLI'en.

Erstatter de rene hukommelsesklasser, så en sag kan ligge i kø, mens et menneske
godkender den fra en anden proces. Kun stdlib (sqlite3).

Tabellerne er proxyens og menneskers. Agenten må aldrig kunne læse filen direkte;
se README ("Proxyen foran Claude Code, Codex m.fl.").
"""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Optional

from .approvals import Ticket
from .proxy import CaseContext, OrderRecord

SCHEMA = """
CREATE TABLE IF NOT EXISTS orders (
    order_id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, customer_name TEXT NOT NULL,
    customer_email TEXT NOT NULL, payment_method TEXT NOT NULL,
    total_ore INTEGER NOT NULL, refunded_ore INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'paid'
);
CREATE TABLE IF NOT EXISTS payments (
    refund_id INTEGER PRIMARY KEY AUTOINCREMENT, idempotency_key TEXT UNIQUE NOT NULL,
    order_id TEXT NOT NULL, amount_ore INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS executed (idempotency_key TEXT PRIMARY KEY, receipt TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS auto_totals (day TEXT PRIMARY KEY, total_ore INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tickets (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT UNIQUE, case_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL, args TEXT NOT NULL, plan TEXT NOT NULL, requested_by TEXT NOT NULL,
    created_at REAL NOT NULL, expires_at REAL NOT NULL, status TEXT NOT NULL,
    decided_by TEXT, result TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS cases (
    case_id TEXT PRIMARY KEY, customer_id TEXT NOT NULL, order_ids TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '', write_actions INTEGER NOT NULL DEFAULT 0, taint TEXT NOT NULL DEFAULT '[]'
);
"""


def connect(path: str | Path) -> sqlite3.Connection:
    p = Path(path)
    if str(path) != ":memory:" and not p.exists():
        # Ny database oprettes med 0600 uanset umask; SQLite giver -wal og -shm samme rettigheder.
        os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    db = sqlite3.connect(str(path), timeout=10, isolation_level=None)   # autocommit; BEGIN ved behov
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.executescript(SCHEMA)
    cols = {r["name"] for r in db.execute("PRAGMA table_info(cases)")}
    if "scopes" not in cols:     # databaser fra før forbindelserne
        db.execute("ALTER TABLE cases ADD COLUMN scopes TEXT NOT NULL DEFAULT '{}'")
    return db


class SqliteOrders:
    def __init__(self, db: sqlite3.Connection):
        self.db = db

    def add(self, o: OrderRecord) -> None:
        self.db.execute("INSERT OR REPLACE INTO orders VALUES (?,?,?,?,?,?,?,?)",
                        (o.order_id, o.customer_id, o.customer_name, o.customer_email, o.payment_method,
                         o.total_ore, o.refunded_ore, o.status))

    def get(self, order_id: str) -> Optional[OrderRecord]:
        r = self.db.execute("SELECT * FROM orders WHERE order_id=?", (order_id,)).fetchone()
        return OrderRecord(**dict(r)) if r else None

    def record_refund(self, order_id: str, amount_ore: int) -> None:
        self.db.execute(
            "UPDATE orders SET refunded_ore = refunded_ore + ?, "
            "status = CASE WHEN refunded_ore + ? >= total_ore THEN 'refunded' ELSE 'partially_refunded' END "
            "WHERE order_id=?", (amount_ore, amount_ore, order_id))


class LedgerPayments:
    """Betalings-adapter, der kun bogfører i databasen. Ingen penge flytter sig.

    En rigtig udbyder (Stripe, Adyen, MobilePay ...) kobles på ved at skrive en klasse med
    samme refund()-metode, der sender idempotency_key videre til udbyderens API."""

    def __init__(self, db: sqlite3.Connection, orders: SqliteOrders):
        self.db, self.orders = db, orders

    def refund(self, *, order_id: str, amount_ore: int, idempotency_key: str) -> dict[str, Any]:
        self.db.execute("BEGIN IMMEDIATE")
        try:
            r = self.db.execute("SELECT * FROM payments WHERE idempotency_key=?", (idempotency_key,)).fetchone()
            if r is None:
                cur = self.db.execute("INSERT INTO payments (idempotency_key, order_id, amount_ore) VALUES (?,?,?)",
                                      (idempotency_key, order_id, amount_ore))
                self.orders.record_refund(order_id, amount_ore)
                rid = cur.lastrowid
            else:
                rid, order_id, amount_ore = r["refund_id"], r["order_id"], r["amount_ore"]
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return {"refund_id": f"RF-{rid:05d}", "order_id": order_id, "amount_ore": amount_ore}

    @property
    def calls(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.execute("SELECT * FROM payments ORDER BY refund_id")]


class SqliteProxyState:
    def __init__(self, db: sqlite3.Connection):
        self.db = db

    def executed(self, key: str) -> Optional[dict[str, Any]]:
        r = self.db.execute("SELECT receipt FROM executed WHERE idempotency_key=?", (key,)).fetchone()
        return json.loads(r["receipt"]) if r else None

    def record_executed(self, key: str, receipt: dict[str, Any]) -> None:
        self.db.execute("INSERT OR IGNORE INTO executed VALUES (?,?)", (key, json.dumps(receipt)))

    def auto_total(self, day: str) -> int:
        r = self.db.execute("SELECT total_ore FROM auto_totals WHERE day=?", (day,)).fetchone()
        return r["total_ore"] if r else 0

    def add_auto_total(self, day: str, amount_ore: int) -> None:
        self.db.execute("INSERT INTO auto_totals VALUES (?,?) ON CONFLICT(day) DO UPDATE "
                        "SET total_ore = total_ore + excluded.total_ore", (day, amount_ore))


class SqliteApprovalQueue:
    def __init__(self, db: sqlite3.Connection):
        self.db = db

    @staticmethod
    def _ticket(r: sqlite3.Row) -> Ticket:
        return Ticket(id=r["id"], case_id=r["case_id"], idempotency_key=r["idempotency_key"],
                      args=json.loads(r["args"]), plan=json.loads(r["plan"]), requested_by=r["requested_by"],
                      created_at=r["created_at"], expires_at=r["expires_at"], status=r["status"],
                      decided_by=r["decided_by"], result=json.loads(r["result"]))

    def submit(self, *, case_id, idempotency_key, args, plan, requested_by, now, ttl_seconds) -> Ticket:
        cur = self.db.execute(
            "INSERT INTO tickets (case_id, idempotency_key, args, plan, requested_by, created_at, expires_at, status) "
            "VALUES (?,?,?,?,?,?,?, 'pending')",
            (case_id, idempotency_key, json.dumps(args), json.dumps(plan), requested_by, now, now + ttl_seconds))
        tid = f"APR-{cur.lastrowid:04d}"
        self.db.execute("UPDATE tickets SET id=? WHERE seq=?", (tid, cur.lastrowid))
        return self.get(tid)  # type: ignore[return-value]

    def get(self, ticket_id: str) -> Optional[Ticket]:
        r = self.db.execute("SELECT * FROM tickets WHERE id=?", (ticket_id,)).fetchone()
        return self._ticket(r) if r else None

    def update(self, t: Ticket) -> None:
        self.db.execute("UPDATE tickets SET status=?, decided_by=?, result=? WHERE id=?",
                        (t.status, t.decided_by, json.dumps(t.result), t.id))

    def find_pending(self, idempotency_key: str) -> Optional[Ticket]:
        r = self.db.execute("SELECT * FROM tickets WHERE idempotency_key=? AND status='pending'",
                            (idempotency_key,)).fetchone()
        return self._ticket(r) if r else None

    def pending(self, now: float) -> list[Ticket]:
        self.db.execute("UPDATE tickets SET status='expired' WHERE status='pending' AND expires_at <= ?", (now,))
        return [self._ticket(r) for r in self.db.execute("SELECT * FROM tickets WHERE status='pending' ORDER BY seq")]


class SqliteCases:
    """Sager oprettes af systemet/et menneske, aldrig af agenten."""

    def __init__(self, db: sqlite3.Connection):
        self.db = db

    def create(self, case_id: str, customer_id: str, order_ids: list[str], message: str = "",
               scopes: dict[str, list[str]] | None = None) -> None:
        self.db.execute("INSERT INTO cases (case_id, customer_id, order_ids, message, scopes) VALUES (?,?,?,?,?)",
                        (case_id, customer_id, json.dumps(sorted(order_ids)), message, json.dumps(scopes or {})))

    def message(self, case_id: str) -> str:
        r = self.db.execute("SELECT message FROM cases WHERE case_id=?", (case_id,)).fetchone()
        return r["message"] if r else ""

    def load(self, proxy, case_id: str) -> CaseContext:
        """Genskaber sagen med samme tokens: proxy.open_case registrerer værdier i fast rækkefølge."""
        r = self.db.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if r is None:
            raise KeyError(f"Sagen {case_id} findes ikke. Opret den med: python3 -m poolicy.admin open-case")
        case = proxy.open_case(case_id, r["customer_id"], json.loads(r["order_ids"]), json.loads(r["scopes"]))
        case.write_actions = r["write_actions"]
        case.taint = json.loads(r["taint"])
        return case

    def reload_counters(self, case: CaseContext) -> None:
        r = self.db.execute("SELECT write_actions, taint FROM cases WHERE case_id=?", (case.case_id,)).fetchone()
        if r:
            case.write_actions = max(case.write_actions, r["write_actions"])
            case.taint = list(dict.fromkeys(case.taint + json.loads(r["taint"])))

    def save(self, case: CaseContext) -> None:
        self.db.execute("UPDATE cases SET write_actions=?, taint=? WHERE case_id=?",
                        (case.write_actions, json.dumps(case.taint), case.case_id))


def build_proxy(db_path: str | Path, *, policy_path: str | Path | None = None, audit_path: str | Path | None = None,
                config_path: str | Path | None = None, connectors: tuple | None = None):
    """Proxy med varig tilstand. Audit-loggen ligger som standard ved siden af databasen.

    Forbindelser læses fra config_path, POOLICY_CONFIG eller <db>.config.json (se connectors/config.py).
    Alle processer (MCP-server, admin, Slack, dashboard) bruger samme fil og ser derfor samme værktøjer."""
    from .audit import AuditLog
    from .connectors.config import load_config
    from .policy import DEFAULT_POLICY_PATH, load_policy
    from .proxy import GuardrailProxy

    db = connect(db_path)
    cfg = load_config(db_path, config_path)
    orders: Any = SqliteOrders(db)
    payments: Any = LedgerPayments(db, orders)
    if cfg.shopify is not None:          # Shopify er kilden til ordrer og refusioner
        orders, payments = cfg.shopify.orders(), cfg.shopify.payments()
    audit = AuditLog(audit_path or Path(db_path).with_suffix(".audit.jsonl"))
    proxy = GuardrailProxy(policy=load_policy(policy_path or DEFAULT_POLICY_PATH), orders=orders,
                           payments=payments, audit=audit, queue=SqliteApprovalQueue(db),
                           state=SqliteProxyState(db), connectors=connectors if connectors is not None else cfg.connectors)
    proxy.db = db
    return proxy, SqliteCases(db)
