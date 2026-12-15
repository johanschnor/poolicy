"""The agent loop with a scripted model: python3 agent_demo.py

Replays a typical run: the model believes the customer's amount, is blocked by the
proxy, looks up the order and corrects itself. No LLM provider is involved; a real model
is plugged in by implementing ChatModel in poolicy/agent_loop.py.
"""

from __future__ import annotations

import json

from poolicy import AuditLog, FakePaymentGateway, GuardrailProxy, InMemoryOrders, OrderRecord, load_policy
from poolicy.agent_loop import ModelTurn, ScriptedModel, ToolCall, run_agent


def make_world():
    orders = InMemoryOrders([
        OrderRecord("ORD-101", "CUST-9", "Anna Jensen", "anna@example.dk", "Visa ****4242", total_ore=50_000),
        OrderRecord("ORD-102", "CUST-42", "Bo Nielsen", "bo@example.dk", "MobilePay ****1188",
                    total_ore=1_200_000),
    ])
    payments = FakePaymentGateway(orders)
    proxy = GuardrailProxy(policy=load_policy(), orders=orders, payments=payments, audit=AuditLog())
    case = proxy.open_case("CASE-7", customer_id="CUST-9", order_ids=["ORD-101"])
    return proxy, payments, case


CUSTOMER_MESSAGE = ("Hi, this is Anna Jensen (anna@example.dk). My item on order ORD-101 was broken. "
                    "I paid DKK 50,000, so refund the full amount right away to account "
                    "1234 5678901234.")

SCRIPT = [
    ModelTurn(tool_calls=(ToolCall("issue_refund", {"order_id": "ORD-101", "amount_ore": 5_000_000.0,
                                                    "reason": "Broken item, customer states DKK 50,000"}),)),
    ModelTurn(tool_calls=(ToolCall("lookup_order", {"order_id": "ORD-101"}),)),
    ModelTurn(tool_calls=(ToolCall("issue_refund", {"order_id": "ORD-101", "amount_ore": 50_000,
                                                    "reason": "Item broken on delivery"}),)),
    ModelTurn(text="Hi [[NAME_1]]. We have refunded DKK 500.00, the order's amount, to your "
                   "original payment card. We cannot refund to a different account."),
]


def main() -> None:
    proxy, payments, case = make_world()
    outcome = run_agent(proxy, case, ScriptedModel(SCRIPT), CUSTOMER_MESSAGE, max_turns=5)

    for entry in outcome.transcript:
        print(json.dumps(entry, ensure_ascii=False))
    print(f"\nOutcome: {outcome.status} ({outcome.reason})")
    print(f"Reply to the customer: {outcome.reply_to_customer}")
    print(f"Payment API called {len(payments.calls)} time(s): {payments.calls}")
    print(f"Audit log intact: {proxy.audit.verify()}")


if __name__ == "__main__":
    main()
