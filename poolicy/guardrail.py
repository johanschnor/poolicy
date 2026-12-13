"""Deterministiske regler for refusion (§3, §5-§10). Ingen LLM, ingen netværk, ingen sideeffekter.

evaluate_refund() får kun fakta fra kildedata og proxyens egen tilstand, aldrig modellens
påstande om, hvad ordren "er". Rækkefølgen af tjek er bevidst: hårde blokeringer før HITL.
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
    # §3: Agenten bestemmer aldrig modtager eller konto.
    forbidden = sorted(k for k in args if k.lower() in policy.forbidden_argument_keys)
    if forbidden:
        return _block(
            "DESTINATION_NOT_ALLOWED",
            f"Feltet/felterne {forbidden} er ikke tilladt. Refusion går altid til ordrens "
            "oprindelige betalingsmiddel. Fjern feltet og prøv igen.",
        )

    missing = [k for k in ("order_id", "amount_ore", "reason") if k not in args]
    if missing:
        return _block("MISSING_FIELD", f"Påkrævede felter mangler: {missing}.")

    # §7: Beløb er heltal i øre. Ingen floats, strenge eller bools.
    amount = args["amount_ore"]
    if type(amount) is not int:
        return _block(
            "INVALID_AMOUNT_TYPE",
            f"amount_ore skal være et heltal i øre (fx 50000 for 500,00 DKK), "
            f"fik {type(amount).__name__}: {amount!r}.",
        )
    if amount <= 0:
        return _block("INVALID_AMOUNT", "Refusionsbeløb skal være større end 0.")

    reason = args["reason"]
    if not isinstance(reason, str) or len(reason.strip()) < policy.min_reason_length:
        return _block(
            "REASON_TOO_SHORT",
            f"En begrundelse på mindst {policy.min_reason_length} tegn er påkrævet.",
        )

    order_id = args["order_id"]

    # §6: Identiteter kommer fra sagen, ikke fra modellens hukommelse.
    if order_id not in case_order_ids:
        return _block(
            "ORDER_NOT_IN_CASE",
            f"Ordre {order_id} hører ikke til den aktive sag. Tilladte ordrer: {sorted(case_order_ids)}.",
        )
    if order is None:
        return _block("UNKNOWN_ORDER", f"Ordre {order_id} findes ikke i kildedatabasen.")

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
            f"Refundér {format_dkk(amount)} på {order.order_id} til {order.customer_name} "
            f"via {order.payment_method}. Ordretotal {format_dkk(order.total_ore)}, "
            f"allerede refunderet {format_dkk(order.refunded_ore)}."
        ),
    }

    if order.status not in ("paid", "partially_refunded"):
        return _block(
            "INVALID_ORDER_STATUS",
            f"Ordre {order_id} har status '{order.status}' og kan ikke refunderes.",
            plan,
        )

    claimed_customer = args.get("customer_id")
    if order.customer_id != case_customer_id or (
        claimed_customer is not None and claimed_customer != order.customer_id
    ):
        # Bevidst uden plan og uden ordrens ejer: fejlbeskeden må ikke lække, hvem der
        # faktisk ejer ordren, for så kan modellen gentage det over for brugeren.
        return _block(
            "CUSTOMER_MISMATCH",
            "Kunde-ID'et i kaldet matcher ikke ordren i den aktive sag. Handling blokeret. "
            "Udelad customer_id; proxyen bruger sagens kunde. Gæt ikke på andre ID'er.",
        )

    # §8: Kildedata vinder. Inkluderer tidligere refusioner på samme ordre.
    remaining = order.total_ore - order.refunded_ore
    if amount > remaining:
        return _block(
            "EXCEEDS_REFUNDABLE",
            f"Beløb {format_dkk(amount)} overstiger det refunderbare restbeløb "
            f"{format_dkk(remaining)} (ordretotal {format_dkk(order.total_ore)}, "
            f"allerede refunderet {format_dkk(order.refunded_ore)}). Tjek beløbet: "
            f"husk at amount_ore er i øre.",
            plan,
        )

    # §7: Den klassiske enhedsfejl: modellen skriver kroner i et felt i øre. 500 i stedet for 50000
    # er gyldigt og under alle grænser, så intet andet fanger det. Præcis 1/100 af ordretotalen
    # eller restbeløbet er næsten aldrig et rigtigt beløb.
    if not human_approved and amount * 100 in (order.total_ore, remaining):
        return _block(
            "SUSPECT_UNIT_ERROR",
            f"Beløbet {format_dkk(amount)} er præcis 1/100 af ordrens beløb ({format_dkk(amount * 100)}). "
            f"amount_ore er i øre: mente du {amount * 100}? Er det lille beløb rigtigt, så send sagen "
            "til en medarbejder.",
            plan,
        )

    if human_approved:
        return Decision("allow", "APPROVED_BY_HUMAN", "Godkendt af menneske og genevalueret.", plan)

    # §9/§10: Grænser, der ikke kan omgås ved at gentage eller splitte.
    if write_actions_in_case >= policy.max_write_actions_per_case:
        return _block(
            "RATE_LIMITED",
            f"Maks. {policy.max_write_actions_per_case} skrivende handlinger pr. sag er nået.",
            plan,
        )

    # §4: Henvendelsen prøvede at styre agenten (falsk log, falsk SYSTEM, værktøjsnavne, omgåelse).
    # Den mister retten til automatisk udbetaling, uanset beløb.
    if taint:
        return Decision(
            "needs_approval",
            "SUSPICIOUS_INPUT",
            f"Henvendelsen indeholder mistænkeligt indhold ({', '.join(taint)}). Alle udbetalinger i "
            "sagen kræver godkendelse af en medarbejder. Sendt til manuel godkendelse.",
            plan,
        )

    # §11: Kumulativ grænse pr. ordre og dagligt loft. Splitting hjælper ikke.
    cumulative = order.refunded_ore + amount
    if cumulative > policy.auto_approve_limit_ore:
        return Decision(
            "needs_approval",
            "HUMAN_APPROVAL_REQUIRED",
            f"Samlet refunderet på ordren bliver {format_dkk(cumulative)}, hvilket er over den "
            f"automatiske grænse på {format_dkk(policy.auto_approve_limit_ore)}. Sendt til manuel godkendelse.",
            plan,
        )
    if auto_total_today_ore + amount > policy.daily_auto_total_limit_ore:
        return Decision(
            "needs_approval",
            "HUMAN_APPROVAL_REQUIRED",
            f"Dagens automatiske refusioner ville overstige "
            f"{format_dkk(policy.daily_auto_total_limit_ore)}. Sendt til manuel godkendelse.",
            plan,
        )

    return Decision("allow", "APPROVED", f"Godkendt: {plan['summary']}", plan)
