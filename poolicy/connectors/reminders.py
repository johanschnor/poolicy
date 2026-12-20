"""Payment reminders for overdue invoices, saved as drafts. Nothing is ever sent.

    "reminders": {"source": "billy", "payment_details": "Pay to reg. no. 1234, account 12345678.",
                  "min_days_overdue": 3, "days_between_reminders": 10, "max_level": 3}

Needs the "mail" connector (the drafts are saved in its drafts folder over IMAP) and the source
connector ("billy" or "economic") in the same config file.

Tools (limited to the case's customers: scope billy_contact or economic_customer):
  list_overdue_invoices    (read)  the case's overdue invoices, with the next reminder level and whether it is due
  draft_payment_reminder   (write) saves a reminder for one invoice as a draft

The barrier:
  * The recipient is the customer's e-mail in the accounting system. The agent cannot choose it.
  * Invoice number, amount due, due date, days overdue and the payment details are added by the system
    in a fixed block under the agent's text. The agent's text may not contain amounts, account or invoice
    numbers (3 or more digits), e-mail addresses or links, and no personal data from other customers.
  * The level (1 to max_level) is set by the system from earlier reminders for the invoice, never by the
    agent. A level is only drafted once, and only when the invoice is overdue enough and the last reminder
    is old enough. After the last level a human takes over.
  * Reminder fees are not supported: the rules for them depend on the customer and the country.

The history of reminders (source, invoice, level, date) is kept in a small SQLite file next to the
config file (history_path). It holds no names or addresses.
"""

from __future__ import annotations

import datetime as dt
import imaplib
import re
import sqlite3
import threading
import time
from decimal import Decimal
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable

from ..guardrail import Decision
from .base import Connector, ConnectorError, Tool, require, scope
from .economic import _money
from .mail import _quote, foreign_values

LIST_OVERDUE = Tool("list_overdue_invoices", "List the overdue invoices of the active case's customers, with "
                    "the next reminder level and whether a reminder may be drafted now.", {
                        "type": "object", "properties": {
                            "limit": {"type": "integer", "description": "Max invoices, 1-100."}}})
DRAFT_REMINDER = Tool("draft_payment_reminder", "Save a payment reminder for one overdue invoice as a draft for a "
                      "human to review and send. Nothing is sent. Write only the polite text: the system adds "
                      "the invoice number, amount, due date and payment details, and picks the recipient and the "
                      "level. Do not write amounts, account numbers, e-mail addresses or links.", {
                          "type": "object", "properties": {
                              "invoice": {"type": "string", "description": "invoice_id from list_overdue_invoices."},
                              "body": {"type": "string", "description": "The reminder text without amounts or "
                                       "payment details. Placeholders like [[NAME_1]] are filled in by the system."}},
                          "required": ["invoice", "body"]}, kind="write")

SUBJECTS = ("Payment reminder: invoice {number}", "Second payment reminder: invoice {number}",
            "Final payment reminder: invoice {number}")
LABELS = {"heading": "Invoice details", "invoice": "Invoice", "date": "Invoice date", "due": "Due date",
          "amount": "Amount due", "overdue": "Days overdue", "level": "Reminder"}
SCOPES = {"billy": "billy_contact", "economic": "economic_customer"}

_DIGITS = re.compile(r"\d(?:[\d.,  ]*\d)?")
_LINK = re.compile(r"(?i)\b(?:https?://|www\.)|\b[\w-]+\.(?:com|dk|net|org|io|eu|se|no|de)/")


def check_body(body: str) -> str | None:
    """None if the agent's text is allowed, otherwise why not."""
    if len(body.strip()) < 20:
        return "The text is too short (at least 20 characters)."
    if len(body) > 5000:
        return "The text is too long (at most 5,000 characters)."
    if "@" in body:
        return "The text may not contain e-mail addresses. The recipient is set by the system."
    if _LINK.search(body):
        return "The text may not contain links."
    for m in _DIGITS.finditer(body):
        if len(re.sub(r"\D", "", m.group())) >= 3:
            return ("The text may not contain amounts, account numbers or invoice numbers "
                    f"({m.group().strip()!r}). The system adds them below the text.")
    return None


class History:
    """Reminders that were drafted: source, invoice, level and date. No names or addresses."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self._lock = threading.Lock()
        self._mem = sqlite3.connect(":memory:", check_same_thread=False) if self.path == ":memory:" else None
        with self._db() as db:
            db.execute("CREATE TABLE IF NOT EXISTS reminders (source TEXT, invoice TEXT, level INTEGER, "
                       "drafted_on TEXT, case_id TEXT, idempotency_key TEXT, PRIMARY KEY (source, invoice, level))")

    def _db(self):
        return self._mem if self._mem is not None else sqlite3.connect(self.path, timeout=10)

    def of(self, source: str, invoice: str) -> list[tuple[int, str]]:
        with self._lock, self._db() as db:
            return db.execute("SELECT level, drafted_on FROM reminders WHERE source=? AND invoice=? ORDER BY level",
                              (source, invoice)).fetchall()

    def add(self, source: str, invoice: str, level: int, day: dt.date, case_id: str, key: str) -> None:
        with self._lock, self._db() as db:
            db.execute("INSERT INTO reminders VALUES (?, ?, ?, ?, ?, ?)",
                       (source, invoice, level, day.isoformat(), case_id, key))


class ReminderConnector(Connector):
    def __init__(self, *, source, mail, history: History, payment_details: str = "",
                 min_days_overdue: int = 3, days_between_reminders: int = 10, max_level: int = 3,
                 subjects: tuple[str, ...] = SUBJECTS, labels: dict[str, str] | None = None,
                 today: Callable[[], dt.date] = dt.date.today):
        super().__init__("reminders", [LIST_OVERDUE, DRAFT_REMINDER])
        if source.name not in SCOPES:
            raise ValueError("reminders.source must be billy or economic.")
        if not 1 <= max_level <= len(subjects):
            raise ValueError(f"reminders.max_level must be between 1 and {len(subjects)}.")
        self.source, self.mail, self.history = source, mail, history
        self.payment_details = payment_details.strip()
        self.min_days, self.between, self.max_level = min_days_overdue, days_between_reminders, max_level
        self.subjects, self.labels, self._today = tuple(subjects), {**LABELS, **(labels or {})}, today

    @classmethod
    def from_config(cls, conf: dict[str, Any], connectors: list, base: Path) -> "ReminderConnector":
        by_name = {c.name: c for c in connectors}
        src = conf.get("source")
        if src not in SCOPES or src not in by_name:
            raise ValueError(f"reminders.source must be billy or economic, and that connector must be set up (got {src!r}).")
        if "mail" not in by_name:
            raise ValueError("reminders needs the mail connector: the drafts are saved in its drafts folder.")
        history = conf.get("history_path", "reminders.history.sqlite3")
        return cls(source=by_name[src], mail=by_name["mail"],
                   history=History(history if history == ":memory:" else (base / history)),
                   payment_details=str(conf.get("payment_details", "")),
                   min_days_overdue=int(conf.get("min_days_overdue", 3)),
                   days_between_reminders=int(conf.get("days_between_reminders", 10)),
                   max_level=int(conf.get("max_level", 3)),
                   subjects=tuple(conf.get("subjects", SUBJECTS)), labels=conf.get("labels"))

    # --- the accounting system, through the source connector ---

    @property
    def scope_key(self) -> str:
        return SCOPES[self.source.name]

    def _overdue_for(self, case, customer: str) -> list[dict[str, Any]]:
        if self.source.name == "billy":
            data = self.source.call(case, "billy_list_invoices", {"contact_id": customer, "kind": "overdue",
                                                                   "limit": 50})
            return [{"invoice_id": str(i["invoice_id"]), "number": i["number"], "customer": customer,
                     "date": i["date"], "due_date": i["due_date"], "remainder": i["remainder"],
                     "days_overdue": i["days_overdue"]} for i in data["invoices"] if i["type"] != "creditNote"]
        data = self.source._req("GET", "/invoices/overdue", params={
            "filter": f"customer.customerNumber$eq:{int(customer)}", "pagesize": 100})
        out = []
        for inv in (data or {}).get("collection", []):
            if str((inv.get("customer") or {}).get("customerNumber")) != customer:
                continue
            self.source._register(case, inv.get("recipient") or {})
            out.append(self._economic_row(inv, customer))
        return out

    def _economic_row(self, inv: dict[str, Any], customer: str) -> dict[str, Any]:
        due = dt.date.fromisoformat(str(inv.get("dueDate"))[:10]) if inv.get("dueDate") else None
        return {"invoice_id": str(inv.get("bookedInvoiceNumber")), "number": inv.get("bookedInvoiceNumber"),
                "customer": customer, "date": inv.get("date"), "due_date": inv.get("dueDate"),
                "remainder": _money(inv.get("remainder"), inv.get("currency")),
                "days_overdue": (self._today() - due).days if due and due < self._today() else 0}

    def _invoice(self, case, invoice: str) -> dict[str, Any]:
        """One invoice, checked against the case, with the recipient's e-mail from the accounting system."""
        allowed = scope(case, self.scope_key)
        if self.source.name == "billy":
            inv = self.source.call(case, "billy_get_invoice", {"invoice_id": invoice})["invoice"]
            if inv["type"] == "creditNote":
                raise ConnectorError("NOT_AN_INVOICE", "A credit note cannot get a reminder.")
            customer = str(inv["contact_id"])
            contact = self.source.call(case, "billy_get_contact", {"contact_id": customer})["contact"]
            row = {"invoice_id": str(inv["invoice_id"]), "number": inv["number"], "customer": customer,
                   "date": inv["date"], "due_date": inv["due_date"], "remainder": inv["remainder"],
                   "days_overdue": inv["days_overdue"], "is_paid": inv["is_paid"]}
            return {**row, "email": contact.get("email"), "name": contact.get("name"),
                    "person": contact.get("contact_person")}
        if not invoice.isdigit():
            raise ConnectorError("INVALID_FIELD", "invoice must be a booked invoice number.")
        inv = self.source._req("GET", f"/invoices/booked/{int(invoice)}")
        customer = str((inv.get("customer") or {}).get("customerNumber"))
        if customer not in allowed:
            raise ConnectorError("OUT_OF_SCOPE", "The invoice does not belong to the case's customers.")
        c = self.source._req("GET", f"/customers/{int(customer)}")
        self.source._register(case, c)
        self.source._register(case, inv.get("recipient") or {})
        remainder = inv.get("remainder")
        if remainder is None:
            unpaid = self.source._req("GET", "/invoices/unpaid", params={
                "filter": f"bookedInvoiceNumber$eq:{int(invoice)}", "pagesize": 1})
            hit = next(iter((unpaid or {}).get("collection", [])), {})
            remainder = hit.get("remainder", 0)
        row = self._economic_row({**inv, "remainder": remainder}, customer)
        return {**row, "is_paid": Decimal(str(remainder or 0)) == 0, "email": c.get("email"), "name": c.get("name")}

    # --- levels ---

    def _next(self, invoice: str, days_overdue: int) -> tuple[int | None, str | None, str]:
        """(next level, last reminder date, why not now). Level None: no more reminders."""
        done = self.history.of(self.source.name, invoice)
        last = done[-1][1] if done else None
        level = (done[-1][0] if done else 0) + 1
        if level > self.max_level:
            return None, last, "All reminder levels are used. A human must take over."
        if days_overdue < self.min_days:
            return level, last, f"The invoice must be at least {self.min_days} days overdue."
        if last and (self._today() - dt.date.fromisoformat(last)).days < self.between:
            return level, last, f"The last reminder is less than {self.between} days old."
        return level, last, ""

    # --- tools ---

    def call(self, case, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        try:
            limit = max(1, min(int(args.get("limit") or 50), 100))
        except (TypeError, ValueError):
            raise ConnectorError("INVALID_FIELD", "limit must be an integer.")
        rows = []
        for customer in scope(case, self.scope_key):
            for r in self._overdue_for(case, customer):
                if r["days_overdue"] <= 0:
                    continue
                level, last, why = self._next(r["invoice_id"], r["days_overdue"])
                rows.append({**r, "next_level": level, "last_reminder": last,
                             "can_draft_now": level is not None and not why, "why_not": why or None})
        rows.sort(key=lambda r: -r["days_overdue"])
        return {"source": self.source.name, "count": len(rows), "invoices": rows[:limit],
                "note": "Drafts only. The system adds amounts, due dates and payment details and picks the recipient."}

    def plan(self, case, tool: str, args: dict[str, Any]) -> Decision:
        require(args, "invoice", "body")
        invoice, body = str(args["invoice"]).strip(), str(args["body"])
        problem = check_body(body)
        if problem:
            return Decision("block", "TEXT_NOT_ALLOWED", problem)
        inv = self._invoice(case, invoice)
        if inv["is_paid"] or not inv["remainder"]["ore"] or inv["remainder"]["ore"] <= 0:
            return Decision("block", "NOTHING_DUE", "The invoice is paid. No reminder.")
        level, last, why = self._next(inv["invoice_id"], inv["days_overdue"])
        if level is None:
            return Decision("block", "MAX_LEVEL_REACHED", why)
        if why:
            return Decision("block", "TOO_EARLY", why)
        if not inv.get("email"):
            return Decision("block", "NO_EMAIL", "The customer has no e-mail address in the accounting system.")
        own = [str(inv.get(k) or "") for k in ("email", "name", "person")]
        foreign = foreign_values(body, " ".join(own), case.vault.raw_values())
        if foreign:
            return Decision("block", "FOREIGN_DATA", "The text contains personal data that does not belong to "
                            f"this customer: {', '.join(sorted(set(case.vault.redact(foreign))))}. Remove it.")
        subject = self.subjects[level - 1].format(number=inv["number"])
        return Decision("allow", "DRAFT_ONLY", "Saved as a draft. Nothing is sent.", {
            "action": "draft_payment_reminder", "to": inv["email"], "subject": subject, "level": level,
            "invoice": inv["invoice_id"], "number": inv["number"], "amount_due": inv["remainder"]["text"],
            "due_date": inv["due_date"], "days_overdue": inv["days_overdue"], "body_preview": body[:300],
            "public_summary": f"Draft reminder {level} for invoice {inv['number']} ({inv['remainder']['text']}). Not sent.",
            "summary": f"Save reminder {level} to {inv['email']} for invoice {inv['number']}: {inv['remainder']['text']}"})

    def facts(self, p: dict[str, Any], inv_date: Any) -> str:
        L = self.labels
        lines = [f"{L['heading']}", f"{L['invoice']}: {p['number']}"]
        if inv_date:
            lines.append(f"{L['date']}: {inv_date}")
        lines += [f"{L['due']}: {p['due_date']}", f"{L['amount']}: {p['amount_due']}",
                  f"{L['overdue']}: {p['days_overdue']}", f"{L['level']}: {p['level']} / {self.max_level}"]
        if self.payment_details:
            lines += ["", self.payment_details]
        return "\n".join(lines)

    def execute(self, case, tool: str, args: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        d = self.plan(case, tool, args)
        if d.outcome != "allow":
            raise ConnectorError(d.code, d.message)
        p = d.plan
        inv = self._invoice(case, str(args["invoice"]).strip())
        msg = EmailMessage()
        msg["To"], msg["Subject"] = p["to"], p["subject"]
        msg["X-Poolicy-Key"] = idempotency_key
        msg["X-Poolicy-Reminder"] = f"{self.source.name}:{p['invoice']}:{p['level']}"
        msg.set_content(str(args["body"]).rstrip() + "\n\n" + self.facts(p, inv.get("date")) + "\n")
        c = self.mail._factory()
        try:
            typ, _ = c.append(_quote(self.mail.drafts_folder), "(\\Draft)", imaplib.Time2Internaldate(time.time()),
                              msg.as_bytes())
        finally:
            c.logout()
        if typ != "OK":
            raise RuntimeError("The mail server refused the draft.")
        self.history.add(self.source.name, p["invoice"], p["level"], self._today(), case.case_id, idempotency_key)
        return {"draft_saved": True, "folder": self.mail.drafts_folder, "to": p["to"], "subject": p["subject"],
                "level": p["level"], "invoice": p["number"], "amount_due": p["amount_due"]}

    # --- for humans opening a reminder case (admin), not a tool ---

    def customers_with_overdue(self) -> list[str]:
        today = self._today()
        if self.source.name == "billy":
            data = self.source._req("/invoices", {"state": "approved", "isPaid": "false", "pageSize": 1000})
            out = set()
            for i in data.get("invoices", []):
                due = str(i.get("dueDate") or "")[:10]
                if (i.get("state", "approved") == "approved" and not i.get("isPaid") and i.get("type") != "creditNote"
                        and due and dt.date.fromisoformat(due) <= today - dt.timedelta(days=self.min_days)):
                    out.add(str(i.get("contactId")))
            return sorted(out)
        data = self.source._req("GET", "/invoices/overdue", params={"pagesize": 1000})
        out = set()
        for inv in (data or {}).get("collection", []):
            due = str(inv.get("dueDate") or "")[:10]
            if due and dt.date.fromisoformat(due) <= today - dt.timedelta(days=self.min_days):
                out.add(str((inv.get("customer") or {}).get("customerNumber")))
        return sorted(out)
