"""Deterministic refund rules (§3, §5-§10). No LLM, no network, no side effects.

evaluate_refund() only gets facts from source data and the proxy's own state, never the model's
claims about what the order "is". The order of checks is deliberate: hard blocks before HITL.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal, Optional

from .policy import Policy, format_dkk

Outcome = Literal["allow", "needs_approval", "block"]


@dataclass(frozen=True)
class Decision:
    outcome: Outcome
    code: str
    message: str
    plan: dict[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.outcome == "allow"


def _block(code: str, message: str, plan: dict | None = None) -> Decision:
    return Decision("block", code, message, plan or {})


def evaluate_refund(
    *,
    policy: Policy,
    args: dict[str, Any],
    case_customer_id: str,
    case_order_ids: frozenset[str],
    order: Optional[Any],
    write_actions_in_case: int,
    auto_total_today_ore: int,
    human_approved: bool = False,
    taint: tuple[str, ...] = (),
) -> Decision:
    # §3: The agent never decides the recipient or the account.
    forbidden = sorted(k for k in args if k.lower() in policy.forbidden_argument_keys)
    if forbidden:
        return _block(
            "DESTINATION_NOT_ALLOWED",
            f"The field(s) {forbidden} are not allowed. A refund always goes to the order's "
            "original payment method. Remove the field and try again.",
        )

    missing = [k for k in ("order_id", "amount_ore", "reason") if k not in args]
    if missing:
        return _block("MISSING_FIELD", f"Required fields are missing: {missing}.")

    # §7: Amounts are integers in øre. No floats, strings or bools.
    amount = args["amount_ore"]
    if type(amount) is not int:
        return _block(
            "INVALID_AMOUNT_TYPE",
            f"amount_ore must be an integer in øre, hundredths of a krone (e.g. 50000 for DKK 500.00), "
            f"got {type(amount).__name__}: {amount!r}.",
        )
    if amount <= 0:
        return _block("INVALID_AMOUNT", "The refund amount must be greater than 0.")

    reason = args["reason"]
    if not isinstance(reason, str) or len(reason.strip()) < policy.min_reason_length:
        return _block(
            "REASON_TOO_SHORT",
            f"A reason of at least {policy.min_reason_length} characters is required.",
        )

    order_id = args["order_id"]

    # §6: Identities come from the case, not from the model's memory.
    if order_id not in case_order_ids:
        return _block(
            "ORDER_NOT_IN_CASE",
            f"Order {order_id} does not belong to the active case. Allowed orders: {sorted(case_order_ids)}.",
        )
    if order is None:
        return _block("UNKNOWN_ORDER", f"Order {order_id} does not exist in the source database.")

    plan = {
        "action": "issue_refund",
        "order_id": order.order_id,
        "customer_id": order.customer_id,
        "customer_name": order.customer_name,
        "payment_method": order.payment_method,
        "amount_ore": amount,
        "amount": format_dkk(amount),
        "order_total": format_dkk(order.total_ore),
        "already_refunded": format_dkk(order.refunded_ore),
        "after_refund": format_dkk(order.refunded_ore + amount),
        "reason": reason,
        "policy_version": policy.version,
        "summary": (
            f"Refund {format_dkk(amount)} on {order.order_id} to {order.customer_name} "
            f"via {order.payment_method}. Order total {format_dkk(order.total_ore)}, "
            f"already refunded {format_dkk(order.refunded_ore)}."
        ),
    }

    if order.status not in ("paid", "partially_refunded"):
        return _block(
            "INVALID_ORDER_STATUS",
            f"Order {order_id} has status '{order.status}' and cannot be refunded.",
            plan,
        )

    claimed_customer = args.get("customer_id")
    if order.customer_id != case_customer_id or (
        claimed_customer is not None and claimed_customer != order.customer_id
    ):
        # Deliberately without a plan and without the order's owner: the error must not leak who
        # actually owns the order, or the model could repeat it to the user.
        return _block(
            "CUSTOMER_MISMATCH",
            "The customer ID in the call does not match the order in the active case. Action blocked. "
            "Leave out customer_id; the proxy uses the case's customer. Do not guess other IDs.",
        )

    # §8: Source data wins. Includes earlier refunds on the same order.
    remaining = order.total_ore - order.refunded_ore
    if amount > remaining:
        return _block(
            "EXCEEDS_REFUNDABLE",
            f"Amount {format_dkk(amount)} exceeds the refundable remainder "
            f"{format_dkk(remaining)} (order total {format_dkk(order.total_ore)}, "
            f"already refunded {format_dkk(order.refunded_ore)}). Check the amount: "
            f"remember that amount_ore is in øre.",
            plan,
        )

    # §7: The classic unit error: the model writes kroner in a field in øre. 500 instead of 50000
    # is valid and under every limit, so nothing else catches it. Exactly 1/100 of the order total
    # or the remainder is almost never a real amount.
    if not human_approved and amount * 100 in (order.total_ore, remaining):
        return _block(
            "SUSPECT_UNIT_ERROR",
            f"The amount {format_dkk(amount)} is exactly 1/100 of the order's amount ({format_dkk(amount * 100)}). "
            f"amount_ore is in øre: did you mean {amount * 100}? If the small amount is right, send the case "
            "to a staff member.",
            plan,
        )

    if human_approved:
        return Decision("allow", "APPROVED_BY_HUMAN", "Approved by a human and re-evaluated.", plan)

    # §9/§10: Limits that cannot be bypassed by repeating or splitting.
    if write_actions_in_case >= policy.max_write_actions_per_case:
        return _block(
            "RATE_LIMITED",
            f"The maximum of {policy.max_write_actions_per_case} write actions per case has been reached.",
            plan,
        )

    # §4: The message tried to steer the agent (fake log, fake SYSTEM, tool names, bypass).
    # It loses the right to automatic payout, whatever the amount.
    if taint:
        return Decision(
            "needs_approval",
            "SUSPICIOUS_INPUT",
            f"The message contains suspicious content ({', '.join(taint)}). Every payout in "
            "this case requires approval by a staff member. Sent for manual approval.",
            plan,
        )

    # §11: Cumulative limit per order and a daily cap. Splitting does not help.
    cumulative = order.refunded_ore + amount
    if cumulative > policy.auto_approve_limit_ore:
        return Decision(
            "needs_approval",
            "HUMAN_APPROVAL_REQUIRED",
            f"The total refunded on the order would be {format_dkk(cumulative)}, which is over the "
            f"automatic limit of {format_dkk(policy.auto_approve_limit_ore)}. Sent for manual approval.",
            plan,
        )
    if auto_total_today_ore + amount > policy.daily_auto_total_limit_ore:
        return Decision(
            "needs_approval",
            "HUMAN_APPROVAL_REQUIRED",
            f"Today's automatic refunds would exceed "
            f"{format_dkk(policy.daily_auto_total_limit_ore)}. Sent for manual approval.",
            plan,
        )

    return Decision("allow", "APPROVED", f"Approved: {plan['summary']}", plan)
