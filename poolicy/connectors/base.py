"""Shared layer for connectors to the company's systems.

A connector describes its tools and does three things:
  * register_case: registers known sensitive values in the case's vault before the agent sees anything.
  * call:          runs a read tool and returns raw data. The proxy redacts the reply.
  * plan/execute:  for write tools: a dry run (Decision) and the actual execution.

The proxy handles everything shared: the allowlist in policy.json, tokens, the case's limits,
idempotency, the approval queue, suspicion, the cap on write actions, redaction and audit.
A connector can therefore never decide on its own to skip a rule.

Secrets (passwords, API keys) are read from environment variables, never from files the agent can see.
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
    """The call reaches outside the case's limits. Becomes a block with the code OUT_OF_SCOPE."""


class ConnectorError(Exception):
    """An expected error from a system (e.g. not found). Becomes a block with a code."""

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
        """Register known sensitive values for the case. Default: nothing."""

    def call(self, case, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        raise ConnectorError("UNKNOWN_TOOL", f"{self.name} does not have the tool {tool}.")

    def plan(self, case, tool: str, args: dict[str, Any]) -> Decision:
        raise ConnectorError("UNKNOWN_TOOL", f"{self.name} cannot write with {tool}.")

    def execute(self, case, tool: str, args: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        raise ConnectorError("UNKNOWN_TOOL", f"{self.name} cannot execute {tool}.")


def scope(case, key: str) -> list[str]:
    return list((getattr(case, "scopes", None) or {}).get(key, []))


def require_scope(case, key: str, value: Any) -> None:
    allowed = scope(case, key)
    if str(value) not in allowed:
        raise ScopeError(f"{key}={value} does not belong to the case. Allowed: {allowed or 'nothing'}.")


def secret(env_name: str | None, what: str) -> str:
    v = os.environ.get(env_name or "")
    if not v:
        raise RuntimeError(f"{what}: the environment variable {env_name} is not set.")
    return v


def require(args: dict[str, Any], *names: str) -> None:
    missing = [n for n in names if args.get(n) in (None, "")]
    if missing:
        raise ConnectorError("MISSING_FIELD", f"Missing field(s): {', '.join(missing)}.")
