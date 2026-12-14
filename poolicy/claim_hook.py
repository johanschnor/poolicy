"""Stop-hook til Claude Code: agentens sidste svar holdes op mod sagens fakta, før turen slutter.

check_reply i MCP-serveren virker kun, hvis agenten kalder den. Denne hook kører altid, når Claude Code
er ved at afslutte en tur. Påstår svaret en refusion, bogføring eller afsendt mail, som ikke er sket,
blokeres afslutningen, og agenten får besked om at rette svaret. Sker det igen i samme tur, stoppes
der ikke igen (for at undgå en løkke), men brugeren får en synlig advarsel.

I .claude/settings.json:

    {"hooks": {"Stop": [{"hooks": [{"type": "command",
        "command": "python3 -m poolicy.claim_hook --db ~/poolicy-data/poolicy.db --case CASE-1"}]}]}}

Læser kun transskriptets sidste svar og poolicys database. Teksten logges ikke, kun resultatet.
Kun stdlib. Andre klienter (fx Codex) kan bruge check_reply eller kalde check_text() selv.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from .claims import check


def last_assistant_text(transcript_path: str) -> str:
    """Teksten i den seneste assistent-besked i Claude Codes transskript (JSONL)."""
    text = ""
    try:
        lines = Path(transcript_path).expanduser().read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    for line in lines:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if entry.get("type") != "assistant":
            continue
        content = (entry.get("message") or {}).get("content")
        parts = [c.get("text", "") for c in content if isinstance(c, dict) and c.get("type") == "text"] \
            if isinstance(content, list) else ([content] if isinstance(content, str) else [])
        if any(p.strip() for p in parts):
            text = "\n".join(parts)
    return text


def decide(result: dict[str, Any], already_retried: bool) -> dict[str, Any] | None:
    if result["status"] == "ok":
        return None
    reason = (f"poolicy: {result['message']} Facts: executed={result['facts']['executed'] or 'nothing'}, "
              f"pending={result['facts']['pending'] or 'nothing'}. {result['honest_status']}")
    if already_retried:
        return {"systemMessage": "Advarsel fra poolicy: svaret ovenfor påstår noget, der ikke er sket. " + reason}
    return {"decision": "block", "reason": reason}


def main(argv: list[str] | None = None, stdin=sys.stdin, stdout=sys.stdout) -> int:
    ap = argparse.ArgumentParser(description="poolicy Stop-hook: tjek agentens svar for falske påstande")
    ap.add_argument("--db", required=True)
    ap.add_argument("--case", required=True)
    ap.add_argument("--audit")
    ap.add_argument("--lang", default="da", choices=["da", "en"])
    a = ap.parse_args(argv)
    try:
        event = json.load(stdin)
    except json.JSONDecodeError:
        return 0
    text = last_assistant_text(str(event.get("transcript_path", "")))
    if not text:
        return 0
    from .sqlite_store import build_proxy
    proxy, cases = build_proxy(str(Path(a.db).expanduser()), audit_path=a.audit)
    try:
        out = decide(check(proxy, SimpleNamespace(case_id=a.case), text, lang=a.lang),
                     bool(event.get("stop_hook_active")))
    finally:
        proxy.db.close()
    if out:
        stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
