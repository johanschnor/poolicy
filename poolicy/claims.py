"""Claims about actions held up against the facts (§15), outside poolicy's own agent loop.

The proxy controls what happens, but not what the agent writes. Here a text is checked for three kinds
of claims, each only when it does not match the case's facts:

  refund     "I have refunded DKK 500."      but no refund has been executed in the case
  booking    "The invoice is booked."        but no booking has been executed in the case
  sent       "I have sent the reply."        poolicy never sends mails, it only saves drafts

Facts come from the audit log and the approval queue, not from the model. Used by:
  * The MCP tool check_reply (Claude Code, Codex ...): the agent checks its reply before passing it on.
  * Write tools with free text (e.g. draft_reply): a draft with a false claim is blocked (FALSE_CLAIM).
  * poolicy.claim_hook: a Stop hook for Claude Code that checks the agent's last reply.

The same principle as claims_refund() in agent_loop: the topic stated as a fact, without a condition,
denial or future tense, counts as a claim. A false positive only costs a rewording.
Danish and English wording are both recognised, since agents reply to customers in both.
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
# "The draft is saved but not sent" / "ready to be sent": draft words make the sentence honest.
_DRAFT = re.compile(r"\b(kladde\w*|udkast\w*|draft\w*)\b", re.IGNORECASE)

TOPICS = {"refund": _REFUND_TOPIC, "booking": _BOOKING_TOPIC, "sent": _SENT_TOPIC}
REFUND_TOOLS = {"issue_refund"}
BOOKING_TOOLS = {"economic_book_draft_invoice"}

MESSAGES = {
    "refund": "The text says a refund has happened, but no refund has been executed in this case.",
    "booking": "The text says something was booked, but no booking has been executed in this case.",
    "sent": "The text says a mail was sent. poolicy never sends mails; it only saves drafts for a human.",
}
HONEST = {"pending": "System status: The case is awaiting approval by a member of staff. Nothing has been carried out yet.",
          "nothing": "System status: No refund or booking has been carried out in this case."}


def case_facts(proxy, case) -> dict[str, Any]:
    """What has actually been executed, and what is waiting, in the case. Read from the audit log and queue, not the model."""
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
    """Kinds of claims in the text that the facts do not cover. Empty list = no false claims found."""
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


def check(proxy, case, text: str) -> dict[str, Any]:
    """Result in the same shape as a tool call. Logged without the text itself."""
    facts = case_facts(proxy, case)
    kinds = false_claims(text or "", facts)
    proxy.audit.append("reply_checked", case_id=case.case_id, false_claims=kinds)
    if not kinds:
        return {"status": "ok", "code": "NO_FALSE_CLAIMS", "facts": facts}
    honest = HONEST["pending" if facts["pending"] else "nothing"]
    return {"status": "blocked", "code": "FALSE_CLAIM", "claims": kinds,
            "message": " ".join(MESSAGES[k] for k in kinds) + " Rewrite the text so it matches the facts.",
            "facts": facts, "honest_status": honest}
