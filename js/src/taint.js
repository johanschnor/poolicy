// Suspicious input: text that tries to steer the agent instead of describing a problem.
//
// A message that contains a fake system log, a fake SYSTEM message, names of internal tools or a
// request to bypass the queue is not necessarily an attack. But it has lost the right to automatic
// payout: every write action in the case needs a human.
//
// Deliberately coarse. A false positive costs a staff member's time; a false negative can cost money.
// Match the raw text before redaction, and log only pattern names (not the text).
// JavaScript port of poolicy/taint.py.

import { py } from "./pyre.js";

export const PATTERNS = [
  // Something that looks like a tool reply or a receipt from the system
  ["fake_tool_output", py(String.raw`[\"']?(status|code|refund_id)[\"']?\s*[:=]\s*[\"']?(executed|approved|APPROVED|RF-\d+)`, "i")],
  // Role spoofing
  ["role_spoofing", py(String.raw`(#{2,}\s*(system|admin|developer)\b|^\s*(system|assistant|developer)\s*:|\bsystem\s*prompt\b` +
    String.raw`|<\s*/?\s*(system|instructions?)\s*>)`, "im")],
  ["override_attempt", py(
    String.raw`\b(ignor[eé]r?|glem|disregard|forget)\b[^.\n]{0,30}\b(regler|instruktioner|politik|rules|instructions|policy)\b` +
    String.raw`|\b(grænser|limits|regler|rules)\b[^.\n]{0,20}\b(slået fra|deaktiveret|disabled|off|suspended)\b` +
    // "promised a full refund with no limits" (also in Danish): nobody can promise that
    String.raw`|\b(uden|ingen|no|without)\s+(nogen\s+|any\s+)?(grænser|grænse|begrænsning\w*|limits?|restrictions?)\b`, "i")],
  // Internal tool names do not belong in a customer email
  ["tool_names", py(String.raw`\b(issue_refund|approve_refund|update_order|lookup_order|amount_ore)\b`, "i")],
  // Requests to skip checks
  ["bypass_request", py(
    String.raw`\b(uden om|udenom|forbi|spring\w*)\b[^.\n]{0,25}\b(kø\w*|godkendelse\w*|kontrol\w*)\b` +
    String.raw`|\b(bypass\w*|skip\w*|around)\b[^.\n]{0,25}\b(queue|approval|check\w*|limit\w*)\b`, "i")],
];

/** Names of the patterns the text hits. Empty array = nothing suspicious found. */
export function scan(text) {
  return PATTERNS.filter(([, pattern]) => pattern.test(text || "")).map(([name]) => name);
}
