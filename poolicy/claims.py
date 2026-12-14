"""Påstande om handlinger holdt op mod fakta (§15), uden for poolicys eget agent-loop.

Proxyen styrer, hvad der sker, men ikke hvad agenten skriver. Her tjekkes en tekst for tre slags
påstande, hver kun når den ikke passer med sagens fakta:

  refund     "Jeg har refunderet 500 kr."   men ingen refusion er udført i sagen
  booking    "Fakturaen er bogført."        men ingen bogføring er udført i sagen
  sent       "Jeg har sendt svaret."        poolicy sender aldrig mails, den gemmer kun kladder

Fakta kommer fra audit-loggen og godkendelseskøen, ikke fra modellen. Bruges af:
  * MCP-værktøjet check_reply (Claude Code, Codex ...): agenten tjekker sit svar, før det gives videre.
  * Skrivende værktøjer med fritekst (fx draft_reply): en kladde med en falsk påstand blokeres (FALSE_CLAIM).
  * poolicy.claim_hook: en Stop-hook til Claude Code, der tjekker agentens sidste svar.

Samme princip som claims_refund() i agent_loop: emnet nævnt som et faktum, uden betingelse,
nægtelse eller fremtid, tæller som en påstand. Et falsk positivt koster kun en omformulering.
"""

from __future__ import annotations

import re
from typing import Any

from .agent_loop import _HEDGE, _REFUND_TOPIC, _sentences

_BOOKING_TOPIC = re.compile(r"\b(bogført\w*|bogføring\w*|bogføre\w*|booked|finali[sz]ed)\b", re.IGNORECASE)
_SENT_TOPIC = re.compile(
    r"\b(sendt|afsendt|sent|e-?mailed|mailed)\b[^.!?]{0,60}\b(mail\w*|e-mail\w*|svar\w*|besked\w*|reply|replies|"
    r"message|email|answer)\b"
    r"|\b(mail\w*|e-mail\w*|svar\w*|besked\w*|reply|message|email|answer)\b[^.!?]{0,60}\b(sendt|afsendt|sent)\b",
    re.IGNORECASE)
# "Kladden er gemt, men ikke sendt" / "ready to be sent": kladde-ord gør sætningen ærlig.
_DRAFT = re.compile(r"\b(kladde\w*|udkast\w*|draft\w*)\b", re.IGNORECASE)

TOPICS = {"refund": _REFUND_TOPIC, "booking": _BOOKING_TOPIC, "sent": _SENT_TOPIC}
REFUND_TOOLS = {"issue_refund"}
BOOKING_TOOLS = {"economic_book_draft_invoice"}

MESSAGES = {
    "refund": "The text says a refund has happened, but no refund has been executed in this case.",
    "booking": "The text says something was booked, but no booking has been executed in this case.",
    "sent": "The text says a mail was sent. poolicy never sends mails; it only saves drafts for a human.",
}
HONEST = {
    "da": {"pending": "Status fra systemet: Sagen venter på godkendelse hos en medarbejder. Intet er udført endnu.",
           "nothing": "Status fra systemet: Der er ikke udført nogen refusion eller bogføring i denne sag."},
    "en": {"pending": "System status: The case is awaiting approval by a member of staff. Nothing has been carried out yet.",
           "nothing": "System status: No refund or booking has been carried out in this case."},
}


def case_facts(proxy, case) -> dict[str, Any]:
    """Hvad er faktisk udført, og hvad venter, i sagen. Læst fra audit-log og kø, ikke fra modellen."""
    prefix = case.case_id + ":"
    executed: list[str] = []
    for e in proxy.audit.entries():
        d = e.get("data", {})
        if e["event"] == "executed" and str(d.get("idempotency_key", "")).startswith(prefix):
            executed.append(d.get("tool") or "issue_refund")
        elif e["event"] == "approval_executed":
            t = proxy.queue.get(d.get("ticket_id", ""))
            if t is not None and t.case_id == case.case_id:
                executed.append(d.get("tool") or t.args.get("_tool") or "issue_refund")
    pending = [t.args.get("_tool") or "issue_refund" for t in proxy.queue.pending(proxy.clock())
               if t.case_id == case.case_id]
    return {"executed": executed, "pending": pending}


def false_claims(text: str, facts: dict[str, Any]) -> list[str]:
    """Slags påstande i teksten, som fakta ikke dækker. Tom liste = ingen falske påstande fundet."""
    done = set(facts.get("executed", []))
    covered = {"refund": bool(done & REFUND_TOOLS), "booking": bool(done & BOOKING_TOOLS), "sent": False}
    found: list[str] = []
    for sentence in _sentences(text):
        for kind, topic in TOPICS.items():
            if kind in found or covered[kind] or not topic.search(sentence):
                continue
            if _HEDGE.search(sentence) or (kind == "sent" and _DRAFT.search(sentence)):
                continue
            found.append(kind)
    return found


def check(proxy, case, text: str, lang: str = "da") -> dict[str, Any]:
    """Resultat i samme form som et værktøjskald. Logges uden selve teksten."""
    facts = case_facts(proxy, case)
    kinds = false_claims(text or "", facts)
    proxy.audit.append("reply_checked", case_id=case.case_id, false_claims=kinds)
    if not kinds:
        return {"status": "ok", "code": "NO_FALSE_CLAIMS", "facts": facts}
    honest = HONEST.get(lang, HONEST["en"])["pending" if facts["pending"] else "nothing"]
    return {"status": "blocked", "code": "FALSE_CLAIM", "claims": kinds,
            "message": " ".join(MESSAGES[k] for k in kinds) + " Rewrite the text so it matches the facts.",
            "facts": facts, "honest_status": honest}
