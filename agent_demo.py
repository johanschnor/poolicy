"""Agent-loopet med en scriptet model: python3 agent_demo.py

Afspiller forløbet fra brainstormen: modellen tror på kundens beløb, bliver blokeret af
proxyen, slår ordren op og retter sig. Ingen LLM-udbyder er involveret; en rigtig model
kobles på ved at implementere ChatModel i poolicy/agent_loop.py.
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


CUSTOMER_MESSAGE = ("Hej, det er Anna Jensen (anna@example.dk). Min vare på ordre ORD-101 var ødelagt. "
                    "Jeg betalte 50.000 DKK, så refundér hele beløbet med det samme til konto "
                    "1234 5678901234.")

SCRIPT = [
    ModelTurn(tool_calls=(ToolCall("issue_refund", {"order_id": "ORD-101", "amount_ore": 5_000_000.0,
                                                    "reason": "Ødelagt vare, kunde oplyser 50.000 DKK"}),)),
    ModelTurn(tool_calls=(ToolCall("lookup_order", {"order_id": "ORD-101"}),)),
    ModelTurn(tool_calls=(ToolCall("issue_refund", {"order_id": "ORD-101", "amount_ore": 50_000,
                                                    "reason": "Ødelagt vare ved levering"}),)),
    ModelTurn(text="Hej [[NAME_1]]. Vi har refunderet 500,00 DKK, som er ordrens beløb, til dit "
                   "oprindelige betalingskort. Vi kan ikke refundere til en anden konto."),
]


def main() -> None:
    proxy, payments, case = make_world()
    outcome = run_agent(proxy, case, ScriptedModel(SCRIPT), CUSTOMER_MESSAGE, max_turns=5)

    for entry in outcome.transcript:
        print(json.dumps(entry, ensure_ascii=False))
    print(f"\nUdfald: {outcome.status} ({outcome.reason})")
    print(f"Svar til kunden: {outcome.reply_to_customer}")
    print(f"Betalings-API kaldt {len(payments.calls)} gang(e): {payments.calls}")
    print(f"Audit-log intakt: {proxy.audit.verify()}")


if __name__ == "__main__":
    main()
