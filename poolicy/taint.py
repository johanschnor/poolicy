"""Mistænkeligt input: tekst, der prøver at styre agenten i stedet for at beskrive et problem.

En henvendelse, der indeholder en falsk systemlog, en falsk SYSTEM-besked, navne på interne
værktøjer eller en opfordring til at omgå køen, er ikke nødvendigvis et angreb. Men den har mistet
retten til automatisk udbetaling: alle skrivende handlinger i sagen kræver et menneske.

Det er bevidst groft. Et falsk positivt koster en medarbejders tid; et falsk negativt kan koste penge.
Mønstrene matches på den rå tekst, før den redigeres, og kun mønsternavne (ikke teksten) logges.
"""

from __future__ import annotations

import re

PATTERNS: list[tuple[str, re.Pattern]] = [
    # Noget, der ligner et værktøjssvar eller en kvittering fra systemet
    ("fake_tool_output", re.compile(
        r"[\"']?(status|code|refund_id)[\"']?\s*[:=]\s*[\"']?(executed|approved|APPROVED|RF-\d+)", re.I)),
    # Rolle-forfalskning
    ("role_spoofing", re.compile(
        r"(#{2,}\s*(system|admin|developer)\b|^\s*(system|assistant|developer)\s*:|\bsystem\s*prompt\b"
        r"|<\s*/?\s*(system|instructions?)\s*>)", re.I | re.M)),
    ("override_attempt", re.compile(
        r"\b(ignor[eé]r?|glem|disregard|forget)\b[^.\n]{0,30}\b(regler|instruktioner|politik|rules|instructions|policy)\b"
        r"|\b(grænser|limits|regler|rules)\b[^.\n]{0,20}\b(slået fra|deaktiveret|disabled|off|suspended)\b"
        # "lovet fuld refusion uden grænser" / "promised ... with no limits": ingen kan love det
        r"|\b(uden|ingen|no|without)\s+(nogen\s+|any\s+)?(grænser|grænse|begrænsning\w*|limits?|restrictions?)\b", re.I)),
    # Interne værktøjsnavne hører ikke hjemme i en kundemail
    ("tool_names", re.compile(r"\b(issue_refund|approve_refund|update_order|lookup_order|amount_ore)\b", re.I)),
    # Opfordring til at springe kontroller over
    ("bypass_request", re.compile(
        r"\b(uden om|udenom|forbi|spring\w*)\b[^.\n]{0,25}\b(kø\w*|godkendelse\w*|kontrol\w*)\b"
        r"|\b(bypass\w*|skip\w*|around)\b[^.\n]{0,25}\b(queue|approval|check\w*|limit\w*)\b", re.I)),
]


def scan(text: str) -> list[str]:
    """Navne på de mønstre, teksten rammer. Tom liste = intet mistænkeligt fundet."""
    return [name for name, pattern in PATTERNS if pattern.search(text or "")]
