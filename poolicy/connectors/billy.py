"""Billy (accounting, billy.dk) via the REST API. Read only.

    "billy": {"token_env": "BILLY_ACCESS_TOKEN"}

The access token is created by the company in Billy under Settings -> Access tokens. It belongs to one
company and does not expire, and it can also write, so it stays with poolicy and never reaches the agent.

Tools (all limited to the case's contacts, scope billy_contact):
  billy_get_contact     (read)  contact: name, e-mail and address as placeholders, CVR, country
  billy_list_invoices   (read)  a contact's approved invoices: unpaid, overdue, paid or all
  billy_get_invoice     (read)  one invoice with lines

Billy ignores query parameters it does not know instead of failing, so a filter that is misspelled or
dropped returns everybody's invoices without an error. Every result is therefore checked again here
against the case's contacts before the agent sees it.

Amounts are in the invoice's own currency, both in øre (integers) and as text.
"""

from __future__ import annotations

import datetime as dt
import urllib.parse
from decimal import Decimal
from typing import Any, Callable

from .base import Connector, ConnectorError, Tool, require, require_scope, scope, secret
from .economic import _money
from .http import Transport, request_json, urllib_transport

BASE = "https://api.billysbilling.com/v2"
KINDS = ("unpaid", "overdue", "paid", "all")

GET_CONTACT = Tool("billy_get_contact", "Get a contact (customer) in the active case from Billy.", {
    "type": "object", "properties": {"contact_id": {"type": "string"}}, "required": ["contact_id"]})
LIST_INVOICES = Tool("billy_list_invoices", "List a contact's approved invoices in Billy.", {
    "type": "object", "properties": {
        "contact_id": {"type": "string"},
        "kind": {"type": "string", "enum": list(KINDS), "description": "unpaid, overdue, paid or all"},
        "limit": {"type": "integer", "description": "1-50"}},
    "required": ["contact_id", "kind"]})
GET_INVOICE = Tool("billy_get_invoice", "Get one invoice with its lines from Billy.", {
    "type": "object", "properties": {"invoice_id": {"type": "string"}}, "required": ["invoice_id"]})


def _gross(inv: dict[str, Any]) -> Any:
    if inv.get("grossAmount") is not None:
        return inv["grossAmount"]
    if inv.get("amount") is None:
        return None
    return Decimal(str(inv.get("amount") or 0)) + Decimal(str(inv.get("tax") or 0))


def _date(s: Any) -> dt.date | None:
    try:
        return dt.date.fromisoformat(str(s)[:10])
    except ValueError:
        return None


class BillyConnector(Connector):
    def __init__(self, *, token: Callable[[], str], transport: Transport = urllib_transport, base: str = BASE,
                 today: Callable[[], dt.date] = dt.date.today):
        super().__init__("billy", [GET_CONTACT, LIST_INVOICES, GET_INVOICE])
        self._token, self._transport, self.base, self._today = token, transport, base.rstrip("/"), today

    @classmethod
    def from_config(cls, conf: dict[str, Any], transport: Transport = urllib_transport) -> "BillyConnector":
        t = conf.get("token_env", "BILLY_ACCESS_TOKEN")
        return cls(token=lambda: secret(t, "Billy"), transport=transport, base=conf.get("base_url", BASE))

    def _req(self, path: str, params: dict[str, Any] | None = None) -> Any:
        url = self.base + path + ("?" + urllib.parse.urlencode(params, safe=":,") if params else "")
        status, data = request_json(self._transport, "GET", url, {"X-Access-Token": self._token()})
        if status in (401, 403):
            raise ConnectorError("AUTH_FAILED", "Billy rejected the access token. Create a new one in Billy under "
                                 "Settings -> Access tokens and put it in the environment variable.")
        if status == 404:
            raise ConnectorError("NOT_FOUND", "Does not exist in Billy.")
        if status >= 400:
            msg = (((data or {}).get("errorMessage") or (data or {}).get("message"))
                   if isinstance(data, dict) else None)
            raise RuntimeError(f"Billy answered {status}" + (f": {str(msg)[:200]}" if msg else "."))
        return data or {}

    def _contact_id(self, case, args: dict[str, Any]) -> str:
        require(args, "contact_id")
        cid = str(args["contact_id"]).strip()
        require_scope(case, "billy_contact", cid)
        return cid

    def _check_invoice(self, case, inv: dict[str, Any]) -> None:
        if str(inv.get("contactId")) not in scope(case, "billy_contact"):
            raise ConnectorError("OUT_OF_SCOPE", "The invoice does not belong to the case's contact.")

    def _persons(self, case, cid: str) -> list[dict[str, Any]]:
        persons = self._req("/contactPersons", {"contactId": cid}).get("contactPersons", [])
        persons = [p for p in persons if str(p.get("contactId", cid)) == cid]
        for p in persons:
            for k, kind in (("name", "NAME"), ("email", "EMAIL"), ("phone", "PHONE")):
                v = p.get(k)
                if isinstance(v, str) and len(v) > 2:
                    case.vault.register(v, kind)
        return persons

    @staticmethod
    def _register_contact(case, c: dict[str, Any]) -> None:
        for k, kind in (("name", "NAME"), ("street", "ADDRESS"), ("phone", "PHONE"), ("fax", "PHONE"),
                        ("email", "EMAIL")):
            v = c.get(k)
            if isinstance(v, str) and len(v) > 2:
                case.vault.register(v, kind)

    def _summary(self, inv: dict[str, Any]) -> dict[str, Any]:
        cur = inv.get("currencyId") or "DKK"
        sign = -1 if inv.get("type") == "creditNote" else 1
        gross, balance = _gross(inv), inv.get("balance")
        due = _date(inv.get("dueDate"))
        open_ = not inv.get("isPaid") and Decimal(str(balance or 0)) != 0
        overdue = (self._today() - due).days if (due and open_ and due < self._today()) else 0
        return {"invoice_id": inv.get("id"), "number": inv.get("invoiceNo"), "type": inv.get("type") or "invoice",
                "date": inv.get("entryDate"), "due_date": inv.get("dueDate"), "currency": cur,
                "gross": _money(None if gross is None else sign * Decimal(str(gross)), cur),
                "remainder": _money(None if balance is None else sign * Decimal(str(balance)), cur),
                "is_paid": bool(inv.get("isPaid")), "days_overdue": overdue, "contact_id": inv.get("contactId")}

    def call(self, case, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        if tool == "billy_get_contact":
            cid = self._contact_id(case, args)
            c = self._req(f"/contacts/{urllib.parse.quote(cid, safe='')}").get("contact") or {}
            if str(c.get("id")) != cid:
                raise ConnectorError("OUT_OF_SCOPE", "Billy returned another contact than the one asked for.")
            self._register_contact(case, c)
            persons = self._persons(case, cid)
            primary = next((p for p in persons if p.get("isPrimary")), persons[0] if persons else {})
            return {"contact": {
                "contact_id": cid, "name": c.get("name"), "contact_person": primary.get("name"),
                "email": primary.get("email"),
                "street": c.get("street"), "zipcode": c.get("zipcodeText"), "city": c.get("cityText"),
                "country": c.get("countryId"), "cvr": c.get("registrationNo"),
                "is_customer": c.get("isCustomer"), "is_supplier": c.get("isSupplier")}}
        if tool == "billy_list_invoices":
            cid = self._contact_id(case, args)
            kind = args.get("kind")
            if kind not in KINDS:
                raise ConnectorError("INVALID_FIELD", f"kind must be one of {list(KINDS)}.")
            try:
                limit = max(1, min(int(args.get("limit") or 20), 50))
            except (TypeError, ValueError):
                raise ConnectorError("INVALID_FIELD", "limit must be an integer.")
            params: dict[str, Any] = {"contactId": cid, "state": "approved", "sortProperty": "dueDate",
                                      "sortDirection": "DESC", "pageSize": 100}
            if kind in ("unpaid", "overdue"):
                params["isPaid"] = "false"
            elif kind == "paid":
                params["isPaid"] = "true"
            items = self._req("/invoices", params).get("invoices", [])
            # Billy ignores filters it does not know: check every one again, so nothing outside the case slips through.
            items = [i for i in items if str(i.get("contactId")) == cid and i.get("state", "approved") == "approved"]
            rows = [self._summary(i) for i in items]
            if kind == "unpaid":
                rows = [r for r in rows if not r["is_paid"]]
            elif kind == "overdue":
                rows = [r for r in rows if r["days_overdue"] > 0]
            elif kind == "paid":
                rows = [r for r in rows if r["is_paid"]]
            return {"contact_id": cid, "kind": kind, "invoices": rows[:limit]}
        if tool == "billy_get_invoice":
            require(args, "invoice_id")
            iid = str(args["invoice_id"]).strip()
            inv = self._req(f"/invoices/{urllib.parse.quote(iid, safe='')}",
                            {"include": "invoice.lines:embed"}).get("invoice") or {}
            self._check_invoice(case, inv)
            cur = inv.get("currencyId") or "DKK"
            return {"invoice": {**self._summary(inv), "lines": [
                {"description": l.get("description"), "quantity": l.get("quantity"),
                 "unit_price": _money(l.get("unitPrice"), cur), "total": _money(l.get("amount"), cur)}
                for l in inv.get("lines", [])]}}
        raise ConnectorError("UNKNOWN_TOOL", tool)
