"""Stop hook for Claude Code: the agent's last reply is held up against the case's facts before the turn ends.

check_reply in the MCP server only works if the agent calls it. This hook always runs when Claude Code
is about to end a turn. If the reply claims a refund, booking or sent mail that has not happened, the
end of the turn is blocked and the agent is told to fix the reply. If it happens again in the same turn,
the hook does not block again (to avoid a loop), but the user gets a visible warning.

In .claude/settings.json:

    {"hooks": {"Stop": [{"hooks": [{"type": "command",
        "command": "python3 -m poolicy.claim_hook --db ~/poolicy-data/poolicy.db --case CASE-1"}]}]}}

Reads only the transcript's last reply and poolicy's database. The text is not logged, only the result.
Stdlib only. Other clients (e.g. Codex) can use check_reply or call check() themselves.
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
    """The text of the latest assistant message in Claude Code's transcript (JSONL)."""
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
        return {"systemMessage": "Warning from poolicy: the reply above claims something that has not happened. " + reason}
    return {"decision": "block", "reason": reason}


def main(argv: list[str] | None = None, stdin=sys.stdin, stdout=sys.stdout) -> int:
    ap = argparse.ArgumentParser(description="poolicy Stop hook: check the agent's reply for false claims")
    ap.add_argument("--db", required=True)
    ap.add_argument("--case", required=True)
    ap.add_argument("--audit")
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
        out = decide(check(proxy, SimpleNamespace(case_id=a.case), text),
                     bool(event.get("stop_hook_active")))
    finally:
        proxy.db.close()
    if out:
        stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
