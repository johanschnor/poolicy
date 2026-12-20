"""GuardrailProxy: the only path from the agent to source data and production APIs.

Flow for every tool call from the model:
  1. Allowlist: unknown tool -> block (§12)
  2. Tokens are resolved in the case vault: unknown token -> block (§2)
  3. Idempotency: the same action twice -> the first result is returned (§9)
  4. Dry run: a plan is built from source data, rules are evaluated deterministically (§5, §8)
  5. allow -> execute | needs_approval -> queue (§11) | block -> structured error
  6. The reply is redacted before it reaches the model (§1), and everything is logged (§13)
Any unexpected error means blocking, never execution (§12).
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .approvals import ApprovalQueue, Approver, Ticket
from .audit import AuditLog
from .concurrency import ActionLock
from .guardrail import Decision, evaluate_refund
from .policy import Policy
from .redaction import UnknownTokenError, Vault
from .taint import scan as scan_for_taint


# ---------- Source data ("system of record") and payment API ----------

@dataclass
class OrderRecord:
    order_id: str
    customer_id: str
    customer_name: str
    customer_email: str
    payment_method: str           # e.g. "Visa ****4242"; never controlled by the agent
    total_ore: int
    refunded_ore: int = 0
    status: str = "paid"          # paid | partially_refunded | refunded | cancelled


class InMemoryOrders:
    def __init__(self, orders: list[OrderRecord]):
        self._orders = {o.order_id: o for o in orders}

    def get(self, order_id: str) -> Optional[OrderRecord]:
        return self._orders.get(order_id)

    def record_refund(self, order_id: str, amount_ore: int) -> None:
        o = self._orders[order_id]
        o.refunded_ore += amount_ore
        o.status = "refunded" if o.refunded_ore >= o.total_ore else "partially_refunded"


class FakePaymentGateway:
    """Stand-in for the real payment API. Has its own idempotency as the last line of defence."""

    def __init__(self, orders: InMemoryOrders):
        self.orders = orders
        self.calls: list[dict[str, Any]] = []
        self._by_key: dict[str, dict[str, Any]] = {}

    def refund(self, *, order_id: str, amount_ore: int, idempotency_key: str) -> dict[str, Any]:
        if idempotency_key in self._by_key:
            return self._by_key[idempotency_key]
        self.orders.record_refund(order_id, amount_ore)
        receipt = {"refund_id": f"RF-{len(self.calls) + 1:05d}", "order_id": order_id, "amount_ore": amount_ore}
        self.calls.append({**receipt, "idempotency_key": idempotency_key})
        self._by_key[idempotency_key] = receipt
        return receipt


class ProxyState:
    """The proxy's memory: executed actions (idempotency) and today's auto total.
    In memory here; sqlite_store.SqliteProxyState shares it between processes."""

    def __init__(self):
        self._done: dict[str, dict[str, Any]] = {}
        self._auto_by_day: dict[str, int] = {}

    def executed(self, key: str) -> Optional[dict[str, Any]]:
        return self._done.get(key)

    def record_executed(self, key: str, receipt: dict[str, Any]) -> None:
        self._done[key] = receipt

    def auto_total(self, day: str) -> int:
        return self._auto_by_day.get(day, 0)

    def add_auto_total(self, day: str, amount_ore: int) -> None:
        self._auto_by_day[day] = self._auto_by_day.get(day, 0) + amount_ore


# ---------- Case context: set by the system, never by the model ----------

@dataclass
class CaseContext:
    case_id: str
    customer_id: str
    order_ids: frozenset[str]
    vault: Vault
    write_actions: int = 0
    taint: list[str] = field(default_factory=list)   # patterns found in input; see taint.py
    operator: str | None = None                       # the signed-in user the agent works for
    scopes: dict[str, list[str]] = field(default_factory=dict)   # e.g. {"mail_folder": ["INBOX"]}; set by a human

    @property
    def requester(self) -> str:
        return f"agent:{self.case_id}" + (f"@{self.operator}" if self.operator else "")


# Fields in write tools that hold text for a human and are checked for false claims.
TEXT_FIELDS = frozenset({"body", "text", "message", "note", "comment", "reply"})


# ---------- Proxy ----------

class GuardrailProxy:
    def __init__(
        self,
        *,
        policy: Policy,
        orders: Any,                  # get(order_id) -> OrderRecord | None
        payments: Any,                # refund(order_id=, amount_ore=, idempotency_key=) -> receipt
        audit: AuditLog | None = None,
        queue: ApprovalQueue | None = None,
        clock: Callable[[], float] = time.time,
        state: ProxyState | None = None,
        connectors: tuple = (),
    ):
        self.policy = policy
        self.orders = orders
        self.payments = payments
        self.audit = audit or AuditLog()
        self.queue = queue or ApprovalQueue()
        self.clock = clock
        self.state = state or ProxyState()
        self.db = None                      # set by sqlite_store.build_proxy
        # Checking and executing write actions happens one at a time. Otherwise two concurrent
        # calls could both see room under the daily limit or on the order and both execute. build_proxy
        # gives a lock that also holds between processes.
        self.action_lock = ActionLock()
        self.connectors = tuple(connectors)
        self._connector_tools: dict[str, tuple[Any, Any]] = {}
        for c in self.connectors:
            for t in c.tools():
                if t.name in self._connector_tools or t.name in ("lookup_order", "issue_refund", "get_case"):
                    raise ValueError(f"The tool {t.name} is defined twice.")
                self._connector_tools[t.name] = (c, t)

    # --- Case life cycle (called by the system) ---

    def tool_specs(self, base: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Tools the agent gets to see: only those policy.json allows."""
        specs = [s for s in base if s["name"] in self.policy.tools]
        specs += [t.spec() for _, t in self._connector_tools.values() if t.name in self.policy.tools]
        return specs

    def open_case(self, case_id: str, customer_id: str, order_ids: list[str],
                  scopes: dict[str, list[str]] | None = None) -> CaseContext:
        vault = Vault(case_id, detect_names=self.policy.detect_names, detect_prose=self.policy.detect_prose)
        for oid in order_ids:
            try:
                o = self.orders.get(oid)
            except Exception:   # the source fails: nothing is registered, and later lookups are blocked (fail closed)
                o = None
            if o:
                vault.register(o.customer_name, "NAME")
                vault.register(o.customer_email, "EMAIL")
                vault.register(o.payment_method, "PAYMENT")
        case = CaseContext(case_id, customer_id, frozenset(order_ids), vault, scopes=dict(scopes or {}))
        for c in self.connectors:
            c.register_case(case)
        self.audit.append("case_opened", case_id=case_id, customer_id=customer_id, order_ids=sorted(order_ids),
                          scopes=case.scopes)
        return case

    def prepare_for_model(self, case: CaseContext, text: str) -> str:
        """All text for the model (customer emails, notes, ...) passes through this barrier.
        The text is also scanned for attempts to steer the agent; findings make the case suspicious (§4)."""
        found = [t for t in scan_for_taint(text) if t not in case.taint]
        if found:
            case.taint.extend(found)
            self.audit.append("input_flagged", case_id=case.case_id, patterns=found)
        return case.vault.redact(text)

    # --- Tool calls from the model ---

    def handle_tool_call(self, case: CaseContext, tool: str, raw_args: dict[str, Any]) -> dict[str, Any]:
        self.audit.append("tool_call", case_id=case.case_id, tool=tool, args=case.vault.redact(raw_args),
                          **({"operator": case.operator} if case.operator else {}))
        try:
            result = self._dispatch(case, tool, raw_args)
        except Exception as exc:  # §12: fail closed
            result = self._blocked(
                "INTERNAL_ERROR_FAIL_CLOSED",
                f"Unexpected error in the proxy ({type(exc).__name__}). Nothing was executed.",
            )
        safe = case.vault.redact(result)
        self.audit.append("tool_result", case_id=case.case_id, tool=tool, result=safe,
                          policy_version=self.policy.version)
        return safe

    def _dispatch(self, case: CaseContext, tool: str, raw_args: dict[str, Any]) -> dict[str, Any]:
        if tool not in self.policy.tools:
            return self._blocked("UNKNOWN_TOOL", f"The tool '{tool}' is not allowed. "
                                 f"Tilladte: {sorted(self.policy.tools)}.")
        if not isinstance(raw_args, dict):
            return self._blocked("MISSING_FIELD", "Arguments must be an object.")
        try:
            args = case.vault.resolve(raw_args)
        except UnknownTokenError as e:
            return self._blocked("UNKNOWN_TOKEN", f"Token {e} was not issued in this case.")

        if tool == "lookup_order":
            return self._lookup_order(case, args)
        if tool == "issue_refund":
            return self._issue_refund(case, args)
        if tool in self._connector_tools:
            return self._connector_call(case, tool, args)
        return self._blocked("UNKNOWN_TOOL", f"The tool '{tool}' has no handler.")

    # --- Forbindelser (connectors/) ---

    def _connector_call(self, case: CaseContext, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        from .connectors.base import ConnectorError, ScopeError
        conn, t = self._connector_tools[tool]
        # Forbidden fields (account, recipient ...) get their own, clearer code further down.
        props = t.parameters.get("properties", {})
        # "5" and 5 are the same invoice: integers from the schema are normalised so the duplicate check works.
        args = {k: (int(v) if props.get(k, {}).get("type") == "integer" and isinstance(v, str)
                    and v.strip().isdigit() else v) for k, v in args.items()}
        unknown = sorted(k for k in set(args) - set(props)
                         if str(k).lower() not in self.policy.forbidden_argument_keys)
        if unknown:
            # E.g. "approved": true or "recipient": ... smuggled in. Only fields from the schema.
            return self._blocked("UNKNOWN_FIELD", f"Unknown fields: {unknown}. Allowed: "
                                 f"{sorted(t.parameters.get('properties', {}))}.")
        try:
            if t.kind == "read":
                result = conn.call(case, tool, args)
                self._scan_result(case, tool, result)
                return {"status": "ok", **result}
            return self._connector_write(case, conn, tool, args)
        except ScopeError as e:
            return self._blocked("OUT_OF_SCOPE", str(e))
        except ConnectorError as e:
            return self._blocked(e.code, str(e))

    def _scan_result(self, case: CaseContext, tool: str, result: Any) -> None:
        """Data from systems (emails, notes, descriptions) is data, not instructions (§4)."""
        texts: list[str] = []

        def walk(v: Any) -> None:
            if isinstance(v, str):
                texts.append(v)
            elif isinstance(v, dict):
                for x in v.values():
                    walk(x)
            elif isinstance(v, (list, tuple)):
                for x in v:
                    walk(x)
        walk(result)
        found = [t for t in scan_for_taint("\n".join(texts)) if t not in case.taint]
        if found:
            case.taint.extend(found)
            self.audit.append("input_flagged", case_id=case.case_id, source=tool, patterns=found)

    def _connector_write(self, case: CaseContext, conn, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        with self.action_lock:
            return self._connector_write_locked(case, conn, tool, args)

    def _connector_write_locked(self, case: CaseContext, conn, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        digest = hashlib.sha256(json.dumps(args, sort_keys=True, default=str).encode()).hexdigest()[:16]
        key = f"{case.case_id}:{tool}:{digest}"
        done = self.state.executed(key)
        if done is not None:
            return {"status": "executed", "code": "DUPLICATE_SUPPRESSED",
                    "message": "The action has already been executed. Nothing new happened.", "receipt": done}
        pending = self.queue.find_pending(key)
        if pending:
            return {"status": "pending_approval", "code": "HUMAN_APPROVAL_REQUIRED",
                    "message": "The action is already waiting for approval.", "ticket_id": pending.id}

        decision = self._evaluate_connector(case, conn, tool, args)
        if decision.outcome == "block":
            return self._blocked(decision.code, decision.message, decision.plan)
        case.write_actions += 1
        if decision.outcome == "needs_approval":
            ticket = self.queue.submit(
                case_id=case.case_id, idempotency_key=key, args={**args, "_tool": tool}, plan=decision.plan,
                requested_by=case.requester, now=self.clock(), ttl_seconds=self.policy.approval_ttl_hours * 3600)
            self.audit.append("approval_requested", case_id=case.case_id, ticket_id=ticket.id, tool=tool,
                              plan=case.vault.redact(decision.plan))
            return {"status": "pending_approval", "code": decision.code, "message": decision.message,
                    "ticket_id": ticket.id, "plan": decision.plan}
        receipt = conn.execute(case, tool, args, key)
        self.state.record_executed(key, receipt)
        self.audit.append("executed", idempotency_key=key, tool=tool, receipt=case.vault.redact(receipt))
        return {"status": "executed", "code": decision.code, "message": decision.message,
                "receipt": receipt, "plan": decision.plan}

    def _evaluate_connector(self, case: CaseContext, conn, tool: str, args: dict[str, Any],
                            human_approved: bool = False) -> Decision:
        """The connector's own dry run first, then the shared rules. Hard blocks always win."""
        bad = sorted(k for k in args if k.lower() in self.policy.forbidden_argument_keys)
        if bad:
            return Decision("block", "DESTINATION_NOT_ALLOWED", f"The agent may not set the fields {bad}.")
        d = conn.plan(case, tool, args)
        plan = {**d.plan, "tool": tool, "policy_version": self.policy.version}
        if d.outcome == "block":
            return Decision("block", d.code, d.message, plan)
        # §15: a draft to a customer must not claim that something happened that did not happen.
        from .claims import MESSAGES, case_facts, false_claims
        text = " ".join(str(v) for k, v in args.items() if k in TEXT_FIELDS and isinstance(v, str))
        kinds = false_claims(text, case_facts(self, case)) if text else []
        if kinds:
            return Decision("block", "FALSE_CLAIM", " ".join(MESSAGES[k] for k in kinds)
                            + " Fix the text so it matches the facts.", plan)
        if human_approved:
            return Decision("allow", "APPROVED_BY_HUMAN", "Approved by a human.", plan)
        # A tool may set its own cap per case (e.g. one reminder per overdue invoice); otherwise the shared one.
        cap = int(self.policy.tools.get(tool, {}).get("max_per_case", self.policy.max_write_actions_per_case))
        if case.write_actions >= cap:
            return Decision("block", "RATE_LIMITED", "The limit for write actions in this case has been reached.", plan)
        if self.policy.tools.get(tool, {}).get("approval") == "always":
            return Decision("needs_approval", "HUMAN_APPROVAL_REQUIRED",
                            "This action always requires approval by a human.", plan)
        if case.taint:
            return Decision("needs_approval", "SUSPICIOUS_INPUT",
                            f"The case contains suspicious input ({', '.join(case.taint)}). Sent for approval.", plan)
        return Decision(d.outcome, d.code, d.message, plan)

    def _lookup_order(self, case: CaseContext, args: dict[str, Any]) -> dict[str, Any]:
        oid = args.get("order_id")
        if oid not in case.order_ids:
            return self._blocked("ORDER_NOT_IN_CASE", f"Order {oid} does not belong to the active case.")
        o = self.orders.get(oid)
        if o is None:
            return self._blocked("UNKNOWN_ORDER", f"Order {oid} does not exist in the source database.")
        return {
            "status": "ok",
            "order": {
                "order_id": o.order_id, "customer_id": o.customer_id, "customer_name": o.customer_name,
                "customer_email": o.customer_email, "payment_method": o.payment_method,
                "total_ore": o.total_ore, "refunded_ore": o.refunded_ore, "status": o.status,
            },
        }

    def _issue_refund(self, case: CaseContext, args: dict[str, Any]) -> dict[str, Any]:
        with self.action_lock:
            return self._issue_refund_locked(case, args)

    def _issue_refund_locked(self, case: CaseContext, args: dict[str, Any]) -> dict[str, Any]:
        key = f"{case.case_id}:{args.get('order_id')}:{args.get('amount_ore')}"

        # §9: idempotency, before anything else is counted or executed.
        done = self.state.executed(key)
        if done is not None:
            return {"status": "executed", "code": "DUPLICATE_SUPPRESSED",
                    "message": "The action has already been executed. Nothing new happened.",
                    "receipt": done}
        pending = self.queue.find_pending(key)
        if pending:
            return {"status": "pending_approval", "code": "HUMAN_APPROVAL_REQUIRED",
                    "message": "The action is already waiting for approval.", "ticket_id": pending.id}

        decision = self._evaluate(case, args)

        if decision.outcome == "block":
            return self._blocked(decision.code, decision.message, decision.plan)

        case.write_actions += 1
        if decision.outcome == "needs_approval":
            ticket = self.queue.submit(
                case_id=case.case_id, idempotency_key=key, args=args, plan=decision.plan,
                requested_by=case.requester, now=self.clock(),
                ttl_seconds=self.policy.approval_ttl_hours * 3600,
            )
            self.audit.append("approval_requested", case_id=case.case_id, ticket_id=ticket.id,
                              plan=case.vault.redact(decision.plan))
            return {"status": "pending_approval", "code": decision.code, "message": decision.message,
                    "ticket_id": ticket.id, "plan": decision.plan}

        receipt = self._execute(key, args)
        self.state.add_auto_total(self._day(), args["amount_ore"])
        return {"status": "executed", "code": decision.code, "message": decision.message,
                "receipt": receipt, "plan": decision.plan}

    # --- Human approval (called from an approval UI, never by the agent) ---

    def approve(self, ticket_id: str, approver: Approver, case: CaseContext) -> dict[str, Any]:
        with self.action_lock:
            return self._approve_locked(ticket_id, approver, case)

    def _approve_locked(self, ticket_id: str, approver: Approver, case: CaseContext) -> dict[str, Any]:
        ticket = self.queue.get(ticket_id)
        err = self._check_approval(ticket, approver, case)
        if err:
            self.audit.append("approval_denied", ticket_id=ticket_id, approver=approver.id, code=err["code"])
            return err
        assert ticket is not None

        partial = self._four_eyes(ticket, approver)
        if partial is not None:
            return partial

        if "_tool" in ticket.args:
            return self._approve_connector(ticket, approver, case)

        # The world may have changed since the request: evaluate again.
        decision = self._evaluate(case, ticket.args, human_approved=True)
        if not decision.allowed:
            ticket.status = "blocked_on_recheck"
            ticket.decided_by = self._deciders(ticket, approver)
            self.queue.update(ticket)
            self.audit.append("approval_blocked_on_recheck", ticket_id=ticket_id, code=decision.code)
            return self._blocked(decision.code, "Re-evaluation at approval failed: " + decision.message)

        receipt = self._execute(ticket.idempotency_key, ticket.args)
        ticket.status, ticket.decided_by, ticket.result = "approved", self._deciders(ticket, approver), receipt
        self.queue.update(ticket)
        self.audit.append("approval_executed", ticket_id=ticket_id, approver=approver.id,
                          approvers=ticket.approvals + [approver.id], receipt=receipt)
        return {"status": "executed", "code": "APPROVED_BY_HUMAN", "receipt": receipt}

    def _approve_connector(self, ticket: Ticket, approver: Approver, case: CaseContext) -> dict[str, Any]:
        args = {k: v for k, v in ticket.args.items() if k != "_tool"}
        tool = ticket.args["_tool"]
        entry = self._connector_tools.get(tool)
        if entry is None or tool not in self.policy.tools:
            return self._blocked("UNKNOWN_TOOL", f"The tool {tool} is no longer enabled.")
        conn = entry[0]
        from .connectors.base import ConnectorError, ScopeError
        try:
            decision = self._evaluate_connector(case, conn, tool, args, human_approved=True)
        except (ConnectorError, ScopeError) as e:
            decision = Decision("block", getattr(e, "code", "OUT_OF_SCOPE"), str(e))
        if not decision.allowed:
            ticket.status, ticket.decided_by = "blocked_on_recheck", self._deciders(ticket, approver)
            self.queue.update(ticket)
            self.audit.append("approval_blocked_on_recheck", ticket_id=ticket.id, code=decision.code)
            return self._blocked(decision.code, "Re-evaluation at approval failed: " + decision.message)
        try:
            receipt = conn.execute(case, tool, args, ticket.idempotency_key)
        except Exception as exc:   # fail closed: the ticket stays queued, nothing is marked executed
            self.audit.append("execution_failed", ticket_id=ticket.id, error=type(exc).__name__)
            return self._blocked("INTERNAL_ERROR_FAIL_CLOSED", f"Execution failed ({type(exc).__name__}). "
                                 "The ticket is still waiting.")
        self.state.record_executed(ticket.idempotency_key, receipt)
        ticket.status, ticket.decided_by, ticket.result = "approved", self._deciders(ticket, approver), receipt
        self.queue.update(ticket)
        self.audit.append("approval_executed", ticket_id=ticket.id, approver=approver.id,
                          approvers=ticket.approvals + [approver.id], tool=tool,
                          receipt=case.vault.redact(receipt))
        return {"status": "executed", "code": "APPROVED_BY_HUMAN", "receipt": receipt}

    def reject(self, ticket_id: str, approver: Approver, note: str = "") -> dict[str, Any]:
        with self.action_lock:
            return self._reject_locked(ticket_id, approver, note)

    def _reject_locked(self, ticket_id: str, approver: Approver, note: str) -> dict[str, Any]:
        ticket = self.queue.get(ticket_id)
        if ticket is None or ticket.status != "pending" or approver.kind != "human":
            return self._blocked("APPROVAL_INVALID", "Cannot reject this ticket.")
        ticket.status, ticket.decided_by = "rejected", approver.id
        self.queue.update(ticket)
        self.audit.append("approval_rejected", ticket_id=ticket_id, approver=approver.id, note=note)
        return {"status": "rejected", "ticket_id": ticket_id}

    def required_approvals(self, ticket: Ticket) -> int:
        """1 or 2. Decided by the current policy, so a stricter policy also applies to queued tickets."""
        if "_tool" in ticket.args:
            return 2 if ticket.args["_tool"] in self.policy.four_eyes_tools else 1
        limit, amount = self.policy.four_eyes_refund_above_ore, ticket.args.get("amount_ore")
        return 2 if limit is not None and isinstance(amount, int) and amount > limit else 1

    def _four_eyes(self, ticket: Ticket, approver: Approver) -> dict[str, Any] | None:
        """None: the approval completes the ticket. Otherwise the reply to the approver (recorded or refused)."""
        need = self.required_approvals(ticket)
        if need < 2:
            return None
        code = None
        if approver.id.startswith("slack:"):
            code, msg = "NAMED_APPROVER_REQUIRED", ("This ticket needs two approvers with a poolicy username. Link your "
                                                    "Slack user to your username, or approve in the dashboard.")
        elif approver.id in ticket.approvals:
            code, msg = "SAME_APPROVER", "You have already approved. A different approver must give the second approval."
        if code:
            self.audit.append("approval_denied", ticket_id=ticket.id, approver=approver.id, code=code)
            return self._blocked(code, msg)
        if len(ticket.approvals) + 1 >= need:
            return None
        if not self.queue.add_approval(ticket, approver.id):
            return self._blocked("APPROVAL_CONFLICT", "The ticket was changed by someone else at the same time. Try again.")
        self.audit.append("approval_recorded", ticket_id=ticket.id, approver=approver.id,
                          approvals=len(ticket.approvals), required=need)
        return {"status": "pending_approval", "code": "SECOND_APPROVAL_REQUIRED", "ticket_id": ticket.id,
                "approvals": list(ticket.approvals), "required": need,
                "message": f"Approval {len(ticket.approvals)} of {need} is recorded. Another approver "
                           "must also approve before anything happens."}

    @staticmethod
    def _deciders(ticket: Ticket, approver: Approver) -> str:
        return ", ".join(ticket.approvals + [approver.id])

    def _check_approval(self, ticket: Ticket | None, approver: Approver, case: CaseContext):
        if ticket is None:
            return self._blocked("APPROVAL_INVALID", "Unknown approval ticket.")
        if ticket.case_id != case.case_id:
            return self._blocked("APPROVAL_INVALID", "The approval belongs to a different case.")
        if approver.kind != "human":
            return self._blocked("APPROVER_NOT_HUMAN", "Only a human can approve.")
        if approver.id == ticket.requested_by or ticket.requested_by.endswith("@" + approver.id):
            # Not the user whose agent asked for the action either.
            return self._blocked("SELF_APPROVAL", "The requester cannot approve their own action.")
        if ticket.status == "pending" and self.clock() >= ticket.expires_at:
            ticket.status = "expired"
            self.queue.update(ticket)
        if ticket.status != "pending":
            return self._blocked("APPROVAL_INVALID", f"The ticket has status '{ticket.status}'.")
        return None

    # --- Internal helpers ---

    def _evaluate(self, case: CaseContext, args: dict[str, Any], human_approved: bool = False) -> Decision:
        oid = args.get("order_id")
        return evaluate_refund(
            policy=self.policy,
            args=args,
            case_customer_id=case.customer_id,
            case_order_ids=case.order_ids,
            order=self.orders.get(oid) if isinstance(oid, str) else None,
            write_actions_in_case=case.write_actions,
            auto_total_today_ore=self.state.auto_total(self._day()),
            human_approved=human_approved,
            taint=tuple(case.taint),
        )

    def _execute(self, key: str, args: dict[str, Any]) -> dict[str, Any]:
        receipt = self.payments.refund(order_id=args["order_id"], amount_ore=args["amount_ore"],
                                       idempotency_key=key)
        self.state.record_executed(key, receipt)
        self.audit.append("executed", idempotency_key=key, receipt=receipt)
        return receipt

    def _day(self) -> str:
        return time.strftime("%Y-%m-%d", time.gmtime(self.clock()))

    @staticmethod
    def _blocked(code: str, message: str, plan: dict | None = None) -> dict[str, Any]:
        out: dict[str, Any] = {"status": "blocked", "code": code, "message": message}
        if plan:
            out["plan"] = plan
        return out
