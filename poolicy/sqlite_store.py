"""Durable state in one SQLite file, shared between the MCP server and the approval CLI.

Replaces the pure in-memory classes, so a ticket can wait in the queue while a human
approves it from another process. Stdlib only (sqlite3).

The tables belong to the proxy and to people. The agent must never be able to read the file directly;
see README ("The proxy in front of Claude Code, Codex and others").
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path
from typing import Any, Optional

from .approvals import Ticket
from .crypto import FieldCipher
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


def _open(path: str | Path) -> sqlite3.Connection:
    db = sqlite3.connect(str(path), timeout=30, isolation_level=None)   # autocommit; BEGIN when needed
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA secure_delete=ON")   # deleted content is overwritten, so it cannot be found in the file afterwards
    return db


def connect(path: str | Path) -> sqlite3.Connection:
    p = Path(path)
    if str(path) != ":memory:" and not p.exists():
        # A new database is created as 0600 whatever the umask; SQLite gives -wal and -shm the same permissions.
        os.close(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    db = _open(path)
    db.execute("PRAGMA journal_mode=WAL")   # readers and one writer at the same time; stored in the file
    db.executescript(SCHEMA)
    cols = {r["name"] for r in db.execute("PRAGMA table_info(cases)")}
    if "scopes" not in cols:     # databases from before connectors
        db.execute("ALTER TABLE cases ADD COLUMN scopes TEXT NOT NULL DEFAULT '{}'")
    if "approvals" not in {r["name"] for r in db.execute("PRAGMA table_info(tickets)")}:   # before four eyes
        db.execute("ALTER TABLE tickets ADD COLUMN approvals TEXT NOT NULL DEFAULT '[]'")
    return db


class ThreadLocalDB:
    """One SQLite connection per thread, so the servers can answer several at once.

    A sqlite3 connection must not be shared between threads. Each thread gets its own, just as each
    process always had its own; transactions (BEGIN IMMEDIATE) and compare-and-swap therefore work
    as they do between processes. A connection is closed when its thread ends."""

    def __init__(self, path: str | Path, first: sqlite3.Connection):
        self.path = str(path)
        self._local = threading.local()
        self._local.conn = first

    def _conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = self._local.conn = _open(self.path)
        return c

    def execute(self, sql: str, params=()) -> sqlite3.Cursor:
        return self._conn().execute(sql, params)

    def executescript(self, sql: str) -> sqlite3.Cursor:
        return self._conn().executescript(sql)

    def release_thread(self) -> None:
        """Close this thread's connection (called when a request is done)."""
        self.close()

    def close(self) -> None:
        c = getattr(self._local, "conn", None)
        if c is not None:
            c.close()
            self._local.conn = None


class SqliteOrders:
    SECRET = ("customer_name", "customer_email", "payment_method")

    def __init__(self, db: sqlite3.Connection, cipher: FieldCipher | None = None):
        self.db, self.c = db, cipher or FieldCipher()

    def add(self, o: OrderRecord) -> None:
        e = lambda col: self.c.enc(getattr(o, col), f"orders.{col}")
        self.db.execute("INSERT OR REPLACE INTO orders VALUES (?,?,?,?,?,?,?,?)",
                        (o.order_id, o.customer_id, e("customer_name"), e("customer_email"), e("payment_method"),
                         o.total_ore, o.refunded_ore, o.status))

    def get(self, order_id: str) -> Optional[OrderRecord]:
        r = self.db.execute("SELECT * FROM orders WHERE order_id=?", (order_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        for col in self.SECRET:
            d[col] = self.c.dec(d[col], f"orders.{col}")
        return OrderRecord(**d)

    def record_refund(self, order_id: str, amount_ore: int) -> None:
        self.db.execute(
            "UPDATE orders SET refunded_ore = refunded_ore + ?, "
            "status = CASE WHEN refunded_ore + ? >= total_ore THEN 'refunded' ELSE 'partially_refunded' END "
            "WHERE order_id=?", (amount_ore, amount_ore, order_id))


class LedgerPayments:
    """Payment adapter that only books in the database. No money moves.

    A real provider (Stripe, Adyen, MobilePay ...) is plugged in by writing a class with
    the same refund() method that passes idempotency_key on to the provider's API."""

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
    def __init__(self, db: sqlite3.Connection, cipher: FieldCipher | None = None):
        self.db, self.c = db, cipher or FieldCipher()

    def executed(self, key: str) -> Optional[dict[str, Any]]:
        r = self.db.execute("SELECT receipt FROM executed WHERE idempotency_key=?", (key,)).fetchone()
        return json.loads(self.c.dec(r["receipt"], "executed.receipt")) if r else None

    def record_executed(self, key: str, receipt: dict[str, Any]) -> None:
        self.db.execute("INSERT OR IGNORE INTO executed VALUES (?,?)",
                        (key, self.c.enc(json.dumps(receipt), "executed.receipt")))

    def auto_total(self, day: str) -> int:
        r = self.db.execute("SELECT total_ore FROM auto_totals WHERE day=?", (day,)).fetchone()
        return r["total_ore"] if r else 0

    def add_auto_total(self, day: str, amount_ore: int) -> None:
        self.db.execute("INSERT INTO auto_totals VALUES (?,?) ON CONFLICT(day) DO UPDATE "
                        "SET total_ore = total_ore + excluded.total_ore", (day, amount_ore))


class SqliteApprovalQueue:
    def __init__(self, db: sqlite3.Connection, cipher: FieldCipher | None = None):
        self.db, self.c = db, cipher or FieldCipher()

    def _ticket(self, r: sqlite3.Row) -> Ticket:
        d = lambda col: json.loads(self.c.dec(r[col], f"tickets.{col}"))
        return Ticket(id=r["id"], case_id=r["case_id"], idempotency_key=r["idempotency_key"],
                      args=d("args"), plan=d("plan"), requested_by=r["requested_by"],
                      created_at=r["created_at"], expires_at=r["expires_at"], status=r["status"],
                      decided_by=r["decided_by"], result=d("result"),
                      approvals=json.loads(r["approvals"]))

    def submit(self, *, case_id, idempotency_key, args, plan, requested_by, now, ttl_seconds) -> Ticket:
        cur = self.db.execute(
            "INSERT INTO tickets (case_id, idempotency_key, args, plan, requested_by, created_at, expires_at, status) "
            "VALUES (?,?,?,?,?,?,?, 'pending')",
            (case_id, idempotency_key, self.c.enc(json.dumps(args), "tickets.args"),
             self.c.enc(json.dumps(plan), "tickets.plan"), requested_by, now, now + ttl_seconds))
        tid = f"APR-{cur.lastrowid:04d}"
        self.db.execute("UPDATE tickets SET id=? WHERE seq=?", (tid, cur.lastrowid))
        return self.get(tid)  # type: ignore[return-value]

    def get(self, ticket_id: str) -> Optional[Ticket]:
        r = self.db.execute("SELECT * FROM tickets WHERE id=?", (ticket_id,)).fetchone()
        return self._ticket(r) if r else None

    def update(self, t: Ticket) -> None:
        self.db.execute("UPDATE tickets SET status=?, decided_by=?, result=? WHERE id=?",
                        (t.status, t.decided_by, self.c.enc(json.dumps(t.result), "tickets.result"), t.id))

    def add_approval(self, t: Ticket, approver_id: str) -> bool:
        """Add an approval if nobody else has changed the ticket in the meantime (dashboard, Slack and admin
        are separate processes). Otherwise two concurrent first approvals could become two."""
        new = t.approvals + [approver_id]
        cur = self.db.execute("UPDATE tickets SET approvals=? WHERE id=? AND status='pending' AND approvals=?",
                              (json.dumps(new), t.id, json.dumps(t.approvals)))
        if cur.rowcount != 1:
            return False
        t.approvals = new
        return True

    def find_pending(self, idempotency_key: str) -> Optional[Ticket]:
        r = self.db.execute("SELECT * FROM tickets WHERE idempotency_key=? AND status='pending'",
                            (idempotency_key,)).fetchone()
        return self._ticket(r) if r else None

    def pending(self, now: float) -> list[Ticket]:
        self.db.execute("UPDATE tickets SET status='expired' WHERE status='pending' AND expires_at <= ?", (now,))
        return [self._ticket(r) for r in self.db.execute("SELECT * FROM tickets WHERE status='pending' ORDER BY seq")]


class SqliteCases:
    """Cases are created by the system or a human, never by the agent."""

    def __init__(self, db: sqlite3.Connection, cipher: FieldCipher | None = None):
        self.db, self.c = db, cipher or FieldCipher()

    def create(self, case_id: str, customer_id: str, order_ids: list[str], message: str = "",
               scopes: dict[str, list[str]] | None = None) -> None:
        self.db.execute("INSERT INTO cases (case_id, customer_id, order_ids, message, scopes) VALUES (?,?,?,?,?)",
                        (case_id, customer_id, json.dumps(sorted(order_ids)), self.c.enc(message, "cases.message"),
                         self.c.enc(json.dumps(scopes or {}), "cases.scopes")))

    def message(self, case_id: str) -> str:
        r = self.db.execute("SELECT message FROM cases WHERE case_id=?", (case_id,)).fetchone()
        return self.c.dec(r["message"], "cases.message") if r else ""

    def load(self, proxy, case_id: str) -> CaseContext:
        """Rebuilds the case with the same tokens: proxy.open_case registers values in a fixed order."""
        r = self.db.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if r is None:
            raise KeyError(f"The case {case_id} does not exist. Create it with: python3 -m poolicy.admin open-case")
        case = proxy.open_case(case_id, r["customer_id"], json.loads(r["order_ids"]),
                               json.loads(self.c.dec(r["scopes"], "cases.scopes")))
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
    """Proxy with durable state. The audit log lives next to the database by default.

    Connectors are read from config_path, POOLICY_CONFIG or <db>.config.json (see connectors/config.py).
    All processes (MCP server, admin, Slack, dashboard) use the same file and therefore see the same tools."""
    from .audit import AuditLog
    from .connectors.config import load_config
    from .policy import DEFAULT_POLICY_PATH, load_policy
    from .proxy import GuardrailProxy

    from .crypto import check_startup, from_env

    from .concurrency import ActionLock

    db: Any = connect(db_path)
    if str(db_path) != ":memory:":
        db = ThreadLocalDB(db_path, db)
    cipher = from_env()            # without POOLICY_DB_KEY: no encryption (doctor reports it)
    check_startup(db, cipher)
    cfg = load_config(db_path, config_path)
    orders: Any = SqliteOrders(db, cipher)
    payments: Any = LedgerPayments(db, orders)
    if cfg.shopify is not None:          # Shopify is the source of orders and refunds
        orders, payments = cfg.shopify.orders(), cfg.shopify.payments()
    audit = AuditLog(audit_path or Path(db_path).with_suffix(".audit.jsonl"))
    proxy = GuardrailProxy(policy=load_policy(policy_path or DEFAULT_POLICY_PATH), orders=orders,
                           payments=payments, audit=audit, queue=SqliteApprovalQueue(db, cipher),
                           state=SqliteProxyState(db, cipher), connectors=connectors if connectors is not None else cfg.connectors)
    proxy.db, proxy.cipher = db, cipher
    if str(db_path) != ":memory:":
        # Write actions one at a time across threads and processes that share the database.
        proxy.action_lock = ActionLock(str(db_path) + ".lock")
    return proxy, SqliteCases(db, cipher)
