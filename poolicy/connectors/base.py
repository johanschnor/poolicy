"""Fælles lag for forbindelser til virksomhedens systemer.

En forbindelse (connector) beskriver sine værktøjer og gør tre ting:
  * register_case: registrerer kendte følsomme værdier i sagens vault, før agenten ser noget.
  * call:          udfører et læseværktøj og returnerer rå data. Proxyen slører svaret.
  * plan/execute:  for skriveværktøjer: et dry-run (Decision) og den egentlige udførelse.

Proxyen står for alt det fælles: allowlist i policy.json, tokens, sagens grænser,
idempotens, godkendelseskø, mistanke, loft over skrivehandlinger, sløring og audit.
En forbindelse kan derfor aldrig selv beslutte at springe en regel over.

Hemmeligheder (adgangskoder, API-nøgler) læses fra miljøvariabler, aldrig fra filer agenten kan se.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Literal

from ..guardrail import Decision


@dataclass(frozen=True)
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    kind: Literal["read", "write"] = "read"

    def spec(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "parameters": self.parameters}


class ScopeError(Exception):
    """Kaldet rækker uden for sagens grænser. Bliver til en blokering med koden OUT_OF_SCOPE."""


class ConnectorError(Exception):
    """Forventet fejl fra et system (fx ikke fundet). Bliver til en blokering med en kode."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class Connector:
    name: str = "connector"
    tools_: list[Tool] = field(default_factory=list)

    def tools(self) -> list[Tool]:
        return list(self.tools_)

    def register_case(self, case) -> None:
        """Registrér kendte følsomme værdier for sagen. Standard: ingenting."""

    def call(self, case, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        raise ConnectorError("UNKNOWN_TOOL", f"{self.name} har ikke værktøjet {tool}.")

    def plan(self, case, tool: str, args: dict[str, Any]) -> Decision:
        raise ConnectorError("UNKNOWN_TOOL", f"{self.name} kan ikke skrive med {tool}.")

    def execute(self, case, tool: str, args: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        raise ConnectorError("UNKNOWN_TOOL", f"{self.name} kan ikke udføre {tool}.")


def scope(case, key: str) -> list[str]:
    return list((getattr(case, "scopes", None) or {}).get(key, []))


def require_scope(case, key: str, value: Any) -> None:
    allowed = scope(case, key)
    if str(value) not in allowed:
        raise ScopeError(f"{key}={value} hører ikke til sagen. Tilladt: {allowed or 'intet'}.")


def secret(env_name: str | None, what: str) -> str:
    v = os.environ.get(env_name or "")
    if not v:
        raise RuntimeError(f"{what}: miljøvariablen {env_name} er ikke sat.")
    return v


def require(args: dict[str, Any], *names: str) -> None:
    missing = [n for n in names if args.get(n) in (None, "")]
    if missing:
        raise ConnectorError("MISSING_FIELD", f"Mangler felt(er): {', '.join(missing)}.")
