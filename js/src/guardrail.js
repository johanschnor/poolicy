// Deterministic refund rules (§3, §5-§10). No LLM, no network, no side effects.
//
// evaluateRefund() only gets facts from source data and the trusted side's own state, never the model's
// claims about what the order "is". The order of checks is deliberate: hard blocks before HITL.
// JavaScript port of poolicy/guardrail.py. The order has the same fields as poolicy's OrderRecord:
// { order_id, customer_id, customer_name, payment_method, total_ore, refunded_ore, status }.

import { formatDkk } from "./policy.js";

const decision = (outcome, code, message, plan = {}) => Object.freeze({ outcome, code, message, plan, allowed: outcome === "allow" });
const block = (code, message, plan) => decision("block", code, message, plan || {});

// Python's type names, so the messages read the same in both versions.
function pyType(v) {
  if (typeof v === "number") return Number.isInteger(v) ? "int" : "float";
  if (typeof v === "string") return "str";
  if (typeof v === "boolean") return "bool";
  if (v === null || v === undefined) return "NoneType";
  if (Array.isArray(v)) return "list";
  return "dict";
}
const pyRepr = (v) => (typeof v === "string" ? `'${v}'` : typeof v === "boolean" ? (v ? "True" : "False") : v == null ? "None" : String(v));

export function evaluateRefund({
  policy, args, caseCustomerId, caseOrderIds, order, writeActionsInCase, autoTotalTodayOre,
  humanApproved = false, taint = [],
}) {
  const orderIds = new Set(caseOrderIds);
  // §3: The agent never decides the recipient or the account.
  const forbidden = Object.keys(args).filter((k) => policy.forbidden_argument_keys.has(k.toLowerCase())).sort();
  if (forbidden.length) {
    return block("DESTINATION_NOT_ALLOWED",
      `The field(s) [${forbidden.map((k) => `'${k}'`).join(", ")}] are not allowed. A refund always goes to the order's ` +
      "original payment method. Remove the field and try again.");
  }

  const missing = ["order_id", "amount_ore", "reason"].filter((k) => !(k in args));
  if (missing.length) return block("MISSING_FIELD", `Required fields are missing: [${missing.map((k) => `'${k}'`).join(", ")}].`);

  // §7: Amounts are integers in øre. No floats, strings or bools.
  const amount = args.amount_ore;
  if (pyType(amount) !== "int") {
    return block("INVALID_AMOUNT_TYPE",
      `amount_ore must be an integer in øre, hundredths of a krone (e.g. 50000 for DKK 500.00), ` +
      `got ${pyType(amount)}: ${pyRepr(amount)}.`);
  }
  if (amount <= 0) return block("INVALID_AMOUNT", "The refund amount must be greater than 0.");

  const reason = args.reason;
  if (typeof reason !== "string" || reason.trim().length < policy.min_reason_length) {
    return block("REASON_TOO_SHORT", `A reason of at least ${policy.min_reason_length} characters is required.`);
  }

  const orderId = args.order_id;

  // §6: Identities come from the case, not from the model's memory.
  if (!orderIds.has(orderId)) {
    return block("ORDER_NOT_IN_CASE",
      `Order ${orderId} does not belong to the active case. Allowed orders: [${[...orderIds].sort().map((k) => `'${k}'`).join(", ")}].`);
  }
  if (order == null) return block("UNKNOWN_ORDER", `Order ${orderId} does not exist in the source database.`);

  const plan = {
    action: "issue_refund",
    order_id: order.order_id,
    customer_id: order.customer_id,
    customer_name: order.customer_name,
    payment_method: order.payment_method,
    amount_ore: amount,
    amount: formatDkk(amount),
    order_total: formatDkk(order.total_ore),
    already_refunded: formatDkk(order.refunded_ore),
    after_refund: formatDkk(order.refunded_ore + amount),
    reason,
    policy_version: policy.version,
    summary:
      `Refund ${formatDkk(amount)} on ${order.order_id} to ${order.customer_name} ` +
      `via ${order.payment_method}. Order total ${formatDkk(order.total_ore)}, ` +
      `already refunded ${formatDkk(order.refunded_ore)}.`,
  };

  if (!["paid", "partially_refunded"].includes(order.status)) {
    return block("INVALID_ORDER_STATUS", `Order ${orderId} has status '${order.status}' and cannot be refunded.`, plan);
  }

  const claimedCustomer = args.customer_id;
  if (order.customer_id !== caseCustomerId || (claimedCustomer != null && claimedCustomer !== order.customer_id)) {
    // Deliberately without a plan and without the order's owner: the error must not leak who
    // actually owns the order, or the model could repeat it to the user.
    return block("CUSTOMER_MISMATCH",
      "The customer ID in the call does not match the order in the active case. Action blocked. " +
      "Leave out customer_id; the proxy uses the case's customer. Do not guess other IDs.");
  }

  // §8: Source data wins. Includes earlier refunds on the same order.
  const remaining = order.total_ore - order.refunded_ore;
  if (amount > remaining) {
    return block("EXCEEDS_REFUNDABLE",
      `Amount ${formatDkk(amount)} exceeds the refundable remainder ` +
      `${formatDkk(remaining)} (order total ${formatDkk(order.total_ore)}, ` +
      `already refunded ${formatDkk(order.refunded_ore)}). Check the amount: ` +
      "remember that amount_ore is in øre.", plan);
  }

  // §7: The classic unit error: the model writes kroner in a field in øre. 500 instead of 50000
  // is valid and under every limit, so nothing else catches it.
  if (!humanApproved && (amount * 100 === order.total_ore || amount * 100 === remaining)) {
    return block("SUSPECT_UNIT_ERROR",
      `The amount ${formatDkk(amount)} is exactly 1/100 of the order's amount (${formatDkk(amount * 100)}). ` +
      `amount_ore is in øre: did you mean ${amount * 100}? If the small amount is right, send the case ` +
      "to a staff member.", plan);
  }

  if (humanApproved) return decision("allow", "APPROVED_BY_HUMAN", "Approved by a human and re-evaluated.", plan);

  // §9/§10: Limits that cannot be bypassed by repeating or splitting.
  if (writeActionsInCase >= policy.max_write_actions_per_case) {
    return block("RATE_LIMITED", `The maximum of ${policy.max_write_actions_per_case} write actions per case has been reached.`, plan);
  }

  // §4: The message tried to steer the agent. It loses the right to automatic payout, whatever the amount.
  if (taint.length) {
    return decision("needs_approval", "SUSPICIOUS_INPUT",
      `The message contains suspicious content (${taint.join(", ")}). Every payout in ` +
      "this case requires approval by a staff member. Sent for manual approval.", plan);
  }

  // §11: Cumulative limit per order and a daily cap. Splitting does not help.
  const cumulative = order.refunded_ore + amount;
  if (cumulative > policy.auto_approve_limit_ore) {
    return decision("needs_approval", "HUMAN_APPROVAL_REQUIRED",
      `The total refunded on the order would be ${formatDkk(cumulative)}, which is over the ` +
      `automatic limit of ${formatDkk(policy.auto_approve_limit_ore)}. Sent for manual approval.`, plan);
  }
  if (autoTotalTodayOre + amount > policy.daily_auto_total_limit_ore) {
    return decision("needs_approval", "HUMAN_APPROVAL_REQUIRED",
      `Today's automatic refunds would exceed ${formatDkk(policy.daily_auto_total_limit_ore)}. Sent for manual approval.`, plan);
  }

  return decision("allow", "APPROVED", `Approved: ${plan.summary}`, plan);
}
