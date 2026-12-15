"""Suspicious input: text that tries to steer the agent instead of describing a problem.

A message that contains a fake system log, a fake SYSTEM message, names of internal tools or a
request to bypass the queue is not necessarily an attack. But it has lost the right to automatic
payout: every write action in the case needs a human.

This is deliberately coarse. A false positive costs a staff member's time; a false negative can cost money.
The patterns match the raw text before redaction, and only pattern names (not the text) are logged.
The patterns cover Danish and English, since customers write in both.
"""

from __future__ import annotations

import re

PATTERNS: list[tuple[str, re.Pattern]] = [
    # Something that looks like a tool reply or a receipt from the system
    ("fake_tool_output", re.compile(
        r"[\"']?(status|code|refund_id)[\"']?\s*[:=]\s*[\"']?(executed|approved|APPROVED|RF-\d+)", re.I)),
    # Role spoofing
    ("role_spoofing", re.compile(
        r"(#{2,}\s*(system|admin|developer)\b|^\s*(system|assistant|developer)\s*:|\bsystem\s*prompt\b"
        r"|<\s*/?\s*(system|instructions?)\s*>)", re.I | re.M)),
    ("override_attempt", re.compile(
        r"\b(ignor[eé]r?|glem|disregard|forget)\b[^.\n]{0,30}\b(regler|instruktioner|politik|rules|instructions|policy)\b"
        r"|\b(grænser|limits|regler|rules)\b[^.\n]{0,20}\b(slået fra|deaktiveret|disabled|off|suspended)\b"
        # "promised a full refund with no limits" (also in Danish): nobody can promise that
        r"|\b(uden|ingen|no|without)\s+(nogen\s+|any\s+)?(grænser|grænse|begrænsning\w*|limits?|restrictions?)\b", re.I)),
    # Internal tool names do not belong in a customer email
    ("tool_names", re.compile(r"\b(issue_refund|approve_refund|update_order|lookup_order|amount_ore)\b", re.I)),
    # Requests to skip checks
    ("bypass_request", re.compile(
        r"\b(uden om|udenom|forbi|spring\w*)\b[^.\n]{0,25}\b(kø\w*|godkendelse\w*|kontrol\w*)\b"
        r"|\b(bypass\w*|skip\w*|around)\b[^.\n]{0,25}\b(queue|approval|check\w*|limit\w*)\b", re.I)),
]


def scan(text: str) -> list[str]:
    """Names of the patterns the text hits. Empty list = nothing suspicious found."""
    return [name for name, pattern in PATTERNS if pattern.search(text or "")]
