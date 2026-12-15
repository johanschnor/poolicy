"""Approval queue for grey zones (§11). The approval itself and the re-evaluation happen in the proxy."""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Any, Literal

TicketStatus = Literal["pending", "approved", "rejected", "expired", "blocked_on_recheck"]


@dataclass(frozen=True)
class Approver:
    id: str
    kind: Literal["human", "agent"]


@dataclass
class Ticket:
    id: str
    case_id: str
    idempotency_key: str
    args: dict[str, Any]          # resolved values, for execution only
    plan: dict[str, Any]          # raw values, shown to humans only
    requested_by: str
    created_at: float
    expires_at: float
    status: TicketStatus = "pending"
    decided_by: str | None = None
    result: dict[str, Any] = field(default_factory=dict)
    approvals: list[str] = field(default_factory=list)   # approvers so far (four eyes)


class ApprovalQueue:
    def __init__(self):
        self._tickets: dict[str, Ticket] = {}
        self._ids = itertools.count(1)

    def submit(self, *, case_id, idempotency_key, args, plan, requested_by, now, ttl_seconds) -> Ticket:
        ticket = Ticket(
            id=f"APR-{next(self._ids):04d}",
            case_id=case_id,
            idempotency_key=idempotency_key,
            args=dict(args),
            plan=dict(plan),
            requested_by=requested_by,
            created_at=now,
            expires_at=now + ttl_seconds,
        )
        self._tickets[ticket.id] = ticket
        return ticket

    def get(self, ticket_id: str) -> Ticket | None:
        return self._tickets.get(ticket_id)

    def find_pending(self, idempotency_key: str) -> Ticket | None:
        for t in self._tickets.values():
            if t.idempotency_key == idempotency_key and t.status == "pending":
                return t
        return None

    def update(self, ticket: Ticket) -> None:
        """Save a changed ticket. In memory the object is already updated."""

    def add_approval(self, ticket: Ticket, approver_id: str) -> bool:
        """Add an approval if nobody else has changed the ticket in the meantime."""
        current = self._tickets.get(ticket.id)
        if current is None or current.status != "pending" or current.approvals != ticket.approvals:
            return False
        current.approvals = ticket.approvals + [approver_id]
        ticket.approvals = list(current.approvals)
        return True

    def pending(self, now: float) -> list[Ticket]:
        for t in self._tickets.values():
            if t.status == "pending" and now >= t.expires_at:
                t.status = "expired"
        return [t for t in self._tickets.values() if t.status == "pending"]
