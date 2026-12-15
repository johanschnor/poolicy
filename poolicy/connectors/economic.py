"""e-conomic (accounting) via the REST API.

    "economic": {"app_secret_env": "ECONOMIC_APP_SECRET", "grant_env": "ECONOMIC_GRANT_TOKEN"}

Tools (all limited to the case's customers, scope economic_customer):
  economic_get_customer         (read)  customer: name and contact details as placeholders, balance
  economic_list_invoices        (read)  invoices: booked, drafts, unpaid or overdue
  economic_get_invoice          (read)  one invoice with lines
  economic_book_draft_invoice   (write) book a draft invoice. Cannot be undone in e-conomic,
                                       so policy.json should require approval ("approval": "always").

Amounts are given both in øre (integers) and as text. e-conomic's public demo agreement
(both keys = "demo") can be used to try the read tools without an account.
"""

from __future__ import annotations

import urllib.parse
from decimal import Decimal
from typing import Any, Callable

from ..guardrail import Decision
from ..policy import format_dkk
from .base import Connector, ConnectorError, Tool, require, require_scope, scope, secret
from .http import Transport, request_json, urllib_transport

BASE = "https://restapi.e-conomic.com"
KINDS = {"booked": "booked", "drafts": "drafts", "unpaid": "unpaid", "overdue": "overdue"}

GET_CUSTOMER = Tool("economic_get_customer", "Get a customer in the active case from e-conomic.", {
    "type": "object", "properties": {"customer_number": {"type": "integer"}}, "required": ["customer_number"]})
LIST_INVOICES = Tool("economic_list_invoices", "List a customer's invoices in e-conomic.", {
    "type": "object", "properties": {
        "customer_number": {"type": "integer"},
        "kind": {"type": "string", "enum": list(KINDS), "description": "booked, drafts, unpaid or overdue"},
        "limit": {"type": "integer", "description": "1-50"}},
    "required": ["customer_number", "kind"]})
GET_INVOICE = Tool("economic_get_invoice", "Get one invoice with its lines.", {
    "type": "object", "properties": {"kind": {"type": "string", "enum": ["booked", "drafts"]},
                                     "number": {"type": "integer"}}, "required": ["kind", "number"]})
BOOK_DRAFT = Tool("economic_book_draft_invoice", "Book (finalise) a draft invoice. This cannot be undone and "
                  "normally needs human approval.", {
                      "type": "object", "properties": {"draft_number": {"type": "integer"}},
                      "required": ["draft_number"]}, kind="write")


def _ore(x: Any) -> int | None:
    if x is None:
        return None
    return int((Decimal(str(x)) * 100).to_integral_value())


def _money(x: Any, currency: str | None) -> dict[str, Any]:
    ore = _ore(x)
    if ore is None:
        return {"ore": None, "text": None}
    text = format_dkk(ore) if (currency or "DKK") == "DKK" else f"{Decimal(ore) / 100} {currency}"
    return {"ore": ore, "text": text}


class EconomicConnector(Connector):
    def __init__(self, *, app_secret: Callable[[], str], grant: Callable[[], str], transport: Transport = urllib_transport,
                 base: str = BASE):
        super().__init__("economic", [GET_CUSTOMER, LIST_INVOICES, GET_INVOICE, BOOK_DRAFT])
        self._secret, self._grant, self._transport, self.base = app_secret, grant, transport, base

    @classmethod
    def from_config(cls, conf: dict[str, Any], transport: Transport = urllib_transport) -> "EconomicConnector":
        a, g = conf.get("app_secret_env", "ECONOMIC_APP_SECRET"), conf.get("grant_env", "ECONOMIC_GRANT_TOKEN")
        return cls(app_secret=lambda: secret(a, "e-conomic"), grant=lambda: secret(g, "e-conomic"),
                   transport=transport, base=conf.get("base_url", BASE))

    def _req(self, method: str, path: str, payload: Any = None, params: dict[str, Any] | None = None) -> Any:
        url = self.base + path + ("?" + urllib.parse.urlencode(params, safe="$:") if params else "")
        status, data = request_json(self._transport, method, url,
                                    {"X-AppSecretToken": self._secret(), "X-AgreementGrantToken": self._grant()}, payload)
        if status == 404:
            raise ConnectorError("NOT_FOUND", "Does not exist in e-conomic.")
        if status >= 400:
            msg = (data or {}).get("message") if isinstance(data, dict) else None
            raise RuntimeError(f"e-conomic answered {status}" + (f": {str(msg)[:200]}" if msg else "."))
        return data

    def _customer_no(self, case, args: dict[str, Any], field: str = "customer_number") -> int:
        require(args, field)
        try:
            n = int(args[field])
        except (TypeError, ValueError):
            raise ConnectorError("INVALID_FIELD", f"{field} must be an integer.")
        require_scope(case, "economic_customer", n)
        return n

    def _register(self, case, obj: dict[str, Any]) -> None:
        for k, kind in (("name", "NAME"), ("email", "EMAIL"), ("address", "ADDRESS"), ("telephoneAndFaxNumber", "PHONE"),
                        ("mobilePhone", "PHONE"), ("attention", "NAME")):
            v = obj.get(k)
            if isinstance(v, str) and len(v) > 2:
                case.vault.register(v, kind)
            elif isinstance(v, dict) and isinstance(v.get("name"), str):
                case.vault.register(v["name"], "NAME")

    def register_case(self, case) -> None:
        pass   # the customer is only fetched when the agent asks for it; so we do not look up without reason

    def _invoice_customer(self, inv: dict[str, Any]) -> int | None:
        c = inv.get("customer") or {}
        return c.get("customerNumber")

    def _check_invoice(self, case, inv: dict[str, Any]) -> None:
        n = self._invoice_customer(inv)
        if str(n) not in scope(case, "economic_customer"):
            raise ConnectorError("OUT_OF_SCOPE", "The invoice does not belong to the case's customer.")
        self._register(case, inv.get("recipient") or {})

    @staticmethod
    def _invoice_summary(inv: dict[str, Any]) -> dict[str, Any]:
        cur = inv.get("currency")
        return {"number": inv.get("bookedInvoiceNumber") or inv.get("draftInvoiceNumber"),
                "date": inv.get("date"), "due_date": inv.get("dueDate"), "currency": cur,
                "net": _money(inv.get("netAmount"), cur), "gross": _money(inv.get("grossAmount"), cur),
                "remainder": _money(inv.get("remainder"), cur) if "remainder" in inv else None,
                "customer_number": (inv.get("customer") or {}).get("customerNumber"),
                "recipient": (inv.get("recipient") or {}).get("name")}

    def call(self, case, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool == "economic_get_customer":
            n = self._customer_no(case, args)
            c = self._req("GET", f"/customers/{n}")
            self._register(case, c)
            return {"customer": {
                "customer_number": c.get("customerNumber"), "name": c.get("name"), "email": c.get("email"),
                "address": c.get("address"), "city": c.get("city"), "cvr": c.get("corporateIdentificationNumber"),
                "currency": c.get("currency"), "balance": _money(c.get("balance"), c.get("currency")),
                "due_amount": _money(c.get("dueAmount"), c.get("currency")), "barred": c.get("barred")}}
        if tool == "economic_list_invoices":
            n = self._customer_no(case, args)
            kind = args.get("kind")
            if kind not in KINDS:
                raise ConnectorError("INVALID_FIELD", f"kind must be one of {list(KINDS)}.")
            limit = max(1, min(int(args.get("limit") or 20), 50))
            data = self._req("GET", f"/invoices/{KINDS[kind]}",
                             params={"filter": f"customer.customerNumber$eq:{n}", "pagesize": limit})
            items = (data or {}).get("collection", [])
            for inv in items:
                self._register(case, inv.get("recipient") or {})
            return {"customer_number": n, "kind": kind, "invoices": [self._invoice_summary(i) for i in items]}
        if tool == "economic_get_invoice":
            require(args, "kind", "number")
            if args["kind"] not in ("booked", "drafts"):
                raise ConnectorError("INVALID_FIELD", "kind must be booked or drafts.")
            inv = self._req("GET", f"/invoices/{args['kind']}/{int(args['number'])}")
            self._check_invoice(case, inv)
            cur = inv.get("currency")
            return {"invoice": {**self._invoice_summary(inv), "lines": [
                {"description": l.get("description"), "quantity": l.get("quantity"),
                 "unit_price": _money(l.get("unitNetPrice"), cur), "total": _money(l.get("totalNetAmount"), cur)}
                for l in inv.get("lines", [])]}}
        raise ConnectorError("UNKNOWN_TOOL", tool)

    def plan(self, case, tool: str, args: dict[str, Any]) -> Decision:
        require(args, "draft_number")
        draft = self._req("GET", f"/invoices/drafts/{int(args['draft_number'])}")
        self._check_invoice(case, draft)
        s = self._invoice_summary(draft)
        return Decision("allow", "BOOK_DRAFT", "The draft can be booked.", {
            "action": "book_draft_invoice", "draft_number": s["number"], "customer_number": s["customer_number"],
            "recipient": s["recipient"], "gross": s["gross"]["text"], "date": s["date"], "due_date": s["due_date"],
            "public_summary": f"Book draft invoice {s['number']} for customer {s['customer_number']}: {s['gross']['text']}.",
            "summary": f"Book draft {s['number']} to {s['recipient']} for {s['gross']['text']}. Cannot be undone."})

    def execute(self, case, tool: str, args: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        n = int(args["draft_number"])
        booked = self._req("POST", "/invoices/booked", {"draftInvoice": {"draftInvoiceNumber": n}})
        return {"booked_invoice_number": booked.get("bookedInvoiceNumber"), "draft_number": n,
                "gross": _money(booked.get("grossAmount"), booked.get("currency"))["text"]}
