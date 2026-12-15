"""Policy-as-code: reglerne ligger i en versioneret fil, ikke i modellens skøn (§5, §14)."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "policy.json"


@dataclass(frozen=True)
class Policy:
    version: str
    tools: MappingProxyType
    auto_approve_limit_ore: int
    daily_auto_total_limit_ore: int
    max_write_actions_per_case: int
    min_reason_length: int
    approval_ttl_hours: int
    forbidden_argument_keys: frozenset
    detect_names: bool = True          # navne i fritekst (names.py); slå kun fra med god grund
    detect_prose: bool = True          # adresser og helbredsord i fritekst (sensitive.py)
    # Fire øjne: to forskellige navngivne mennesker skal godkende (ud over den, der bad om det).
    four_eyes_refund_above_ore: int | None = None
    four_eyes_tools: frozenset = frozenset()


def load_policy(path: str | Path = DEFAULT_POLICY_PATH) -> Policy:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    refund = raw["refund"]
    return Policy(
        version=raw["version"],
        tools=MappingProxyType({k: dict(v) for k, v in raw["tools"].items()}),
        auto_approve_limit_ore=int(refund["auto_approve_limit_ore"]),
        daily_auto_total_limit_ore=int(refund["daily_auto_total_limit_ore"]),
        max_write_actions_per_case=int(refund["max_write_actions_per_case"]),
        min_reason_length=int(refund["min_reason_length"]),
        approval_ttl_hours=int(refund["approval_ttl_hours"]),
        forbidden_argument_keys=frozenset(k.lower() for k in raw["forbidden_argument_keys"]),
        detect_names=bool(raw.get("redaction", {}).get("free_text_names", True)),
        detect_prose=bool(raw.get("redaction", {}).get("free_text_health_and_addresses", True)),
        four_eyes_refund_above_ore=(None if raw.get("four_eyes", {}).get("refund_above_ore") is None
                                    else int(raw["four_eyes"]["refund_above_ore"])),
        four_eyes_tools=frozenset(raw.get("four_eyes", {}).get("tools", [])),
    )


def format_dkk(ore: int) -> str:
    """500000 -> '5.000,00 DKK' (dansk notation, kun til visning for mennesker)."""
    sign = "-" if ore < 0 else ""
    kr, o = divmod(abs(ore), 100)
    return f"{sign}{kr:,}".replace(",", ".") + f",{o:02d} DKK"
