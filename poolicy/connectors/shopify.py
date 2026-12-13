"""Shopify som kilde til ordrer og refusioner (GraphQL Admin API).

Shopify er ikke et nyt sæt værktøjer, men en ny bagside til de eksisterende lookup_order og
issue_refund. Derfor gælder alle refusionsreglerne (grænser, kunde, beløb i øre, kø, mistanke)
uændret for Shopify-ordrer.

    "shopify": {"shop": "din-butik.myshopify.com", "token_env": "SHOPIFY_ADMIN_TOKEN", "currency": "DKK"}

Sagens ordrer angives som Shopifys numeriske ordre-ID (fx 5551234567890) og kundens som
Shopifys numeriske kunde-ID. Appen skal have read_orders og write_orders.

Idempotens: refusionen får noten "poolicy:<nøgle>". Før en ny refusion tjekkes ordrens
eksisterende refusioner for den note, så en retry aldrig udbetaler to gange.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Optional

from ..proxy import OrderRecord
from .base import secret
from .http import Transport, request_json, urllib_transport

API_VERSION = "2025-10"

ORDER_QUERY = """
query PoolicyOrder($id: ID!) {
  order(id: $id) {
    id name email cancelledAt displayFinancialStatus
    customer { id displayName email }
    totalPriceSet { shopMoney { amount currencyCode } }
    totalRefundedSet { shopMoney { amount currencyCode } }
    transactions(first: 25) {
      id kind status gateway
      amountSet { shopMoney { amount currencyCode } }
      paymentDetails { ... on CardPaymentDetails { company number } }
    }
    refunds(first: 50) { id note totalRefundedSet { shopMoney { amount } } }
  }
}"""

REFUND_MUTATION = """
mutation PoolicyRefund($input: RefundInput!) {
  refundCreate(input: $input) {
    refund { id totalRefundedSet { shopMoney { amount currencyCode } } }
    userErrors { field message }
  }
}"""

STATUS = {"PAID": "paid", "PARTIALLY_REFUNDED": "partially_refunded", "REFUNDED": "refunded"}


def to_minor(amount: str) -> int:
    try:
        d = Decimal(str(amount)) * 100
    except InvalidOperation:
        raise RuntimeError(f"Ugyldigt beløb fra Shopify: {amount!r}")
    if d != d.to_integral_value():
        raise RuntimeError(f"Beløbet {amount} har mere end to decimaler.")
    return int(d)


def from_minor(ore: int) -> str:
    return f"{ore // 100}.{ore % 100:02d}"


def _gid(kind: str, value: str) -> str:
    return value if value.startswith("gid://") else f"gid://shopify/{kind}/{value}"


def _tail(gid: str | None) -> str:
    return (gid or "").rsplit("/", 1)[-1]


class ShopifyClient:
    def __init__(self, shop: str, token: Callable[[], str], *, api_version: str = API_VERSION,
                 transport: Transport = urllib_transport):
        if not shop.endswith(".myshopify.com") or "/" in shop:
            raise ValueError("shop skal være butikkens domæne, fx din-butik.myshopify.com")
        self.url = f"https://{shop}/admin/api/{api_version}/graphql.json"
        self._token, self._transport = token, transport

    def graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        status, data = request_json(self._transport, "POST", self.url,
                                    {"X-Shopify-Access-Token": self._token()},
                                    {"query": query, "variables": variables})
        if status != 200 or not isinstance(data, dict):
            raise RuntimeError(f"Shopify svarede {status}.")
        if data.get("errors"):
            raise RuntimeError("Shopify-fejl: " + "; ".join(str(e.get("message", e)) for e in data["errors"])[:300])
        return data["data"]

    def order(self, order_id: str) -> Optional[dict[str, Any]]:
        return self.graphql(ORDER_QUERY, {"id": _gid("Order", order_id)}).get("order")


class ShopifyOrders:
    def __init__(self, client: ShopifyClient, currency: str = "DKK"):
        self.client, self.currency = client, currency

    def get(self, order_id: str) -> Optional[OrderRecord]:
        if not str(order_id).isdigit():
            return None                        # kun numeriske Shopify-ID'er; alt andet er ukendt
        o = self.client.order(order_id)
        if o is None:
            return None
        total = o["totalPriceSet"]["shopMoney"]
        if total["currencyCode"] != self.currency:
            raise RuntimeError(f"Ordren er i {total['currencyCode']}, poolicy er sat op til {self.currency}.")
        customer = o.get("customer") or {}
        card = next((t.get("paymentDetails") for t in o.get("transactions", [])
                     if t.get("paymentDetails") and t.get("status") == "SUCCESS"), None) or {}
        gateway = next((t["gateway"] for t in o.get("transactions", []) if t.get("status") == "SUCCESS"), "ukendt")
        payment = f"{card.get('company', '')} {card.get('number', '')}".strip() or gateway
        status = "cancelled" if o.get("cancelledAt") else STATUS.get(o.get("displayFinancialStatus", ""),
                                                                    str(o.get("displayFinancialStatus", "")).lower())
        return OrderRecord(
            order_id=str(order_id), customer_id=_tail(customer.get("id")) or "ukendt",
            customer_name=customer.get("displayName") or "ukendt", customer_email=customer.get("email") or o.get("email") or "",
            payment_method=payment, total_ore=to_minor(total["amount"]),
            refunded_ore=to_minor(o["totalRefundedSet"]["shopMoney"]["amount"]), status=status)


class ShopifyPayments:
    def __init__(self, client: ShopifyClient):
        self.client = client

    def refund(self, *, order_id: str, amount_ore: int, idempotency_key: str) -> dict[str, Any]:
        o = self.client.order(order_id)
        if o is None:
            raise RuntimeError("Ordren findes ikke længere i Shopify.")
        note = f"poolicy:{idempotency_key}"
        for r in o.get("refunds", []):
            if r.get("note") == note:            # allerede udført, fx før et netværksnedbrud
                return {"refund_id": _tail(r["id"]), "order_id": order_id,
                        "amount_ore": to_minor(r["totalRefundedSet"]["shopMoney"]["amount"]), "replayed": True}
        parent = next((t for t in o.get("transactions", [])
                       if t.get("kind") in ("SALE", "CAPTURE") and t.get("status") == "SUCCESS"), None)
        if parent is None:
            raise RuntimeError("Ordren har ingen gennemført betaling at refundere.")
        data = self.client.graphql(REFUND_MUTATION, {"input": {
            "orderId": o["id"], "note": note, "notify": False,
            "transactions": [{"orderId": o["id"], "parentId": parent["id"], "kind": "REFUND",
                              "gateway": parent["gateway"], "amount": from_minor(amount_ore)}]}})
        res = data["refundCreate"]
        if res.get("userErrors"):
            raise RuntimeError("Shopify afviste refusionen: " + "; ".join(e["message"] for e in res["userErrors"])[:300])
        refund = res["refund"]
        return {"refund_id": _tail(refund["id"]), "order_id": order_id,
                "amount_ore": to_minor(refund["totalRefundedSet"]["shopMoney"]["amount"])}


@dataclass
class ShopifySetup:
    client: ShopifyClient
    currency: str = "DKK"

    @classmethod
    def from_config(cls, conf: dict[str, Any], transport: Transport = urllib_transport) -> "ShopifySetup":
        token_env = conf.get("token_env", "SHOPIFY_ADMIN_TOKEN")
        client = ShopifyClient(conf["shop"], lambda: secret(token_env, "Shopify"),
                               api_version=conf.get("api_version", API_VERSION), transport=transport)
        return cls(client, conf.get("currency", "DKK"))

    def orders(self) -> ShopifyOrders:
        return ShopifyOrders(self.client, self.currency)

    def payments(self) -> ShopifyPayments:
        return ShopifyPayments(self.client)
