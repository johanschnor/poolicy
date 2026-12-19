// Policy as code: the rules live in a versioned file, not in the model's judgement (§5, §14).
// Same file format as poolicy/policy.json. JavaScript port of poolicy/policy.py.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const DEFAULT_POLICY_PATH = path.join(path.dirname(path.dirname(fileURLToPath(import.meta.url))), "policy.json");

/** Load a policy from a file path, or from an already parsed object. Returns a frozen object. */
export function loadPolicy(source = DEFAULT_POLICY_PATH) {
  const raw = typeof source === "string" ? JSON.parse(fs.readFileSync(source, "utf8")) : source;
  const refund = raw.refund;
  const fourEyes = raw.four_eyes || {};
  const redaction = raw.redaction || {};
  const int = (v) => Math.trunc(Number(v));
  return Object.freeze({
    version: raw.version,
    tools: Object.freeze(Object.fromEntries(Object.entries(raw.tools).map(([k, v]) => [k, Object.freeze({ ...v })]))),
    auto_approve_limit_ore: int(refund.auto_approve_limit_ore),
    daily_auto_total_limit_ore: int(refund.daily_auto_total_limit_ore),
    max_write_actions_per_case: int(refund.max_write_actions_per_case),
    min_reason_length: int(refund.min_reason_length),
    approval_ttl_hours: int(refund.approval_ttl_hours),
    forbidden_argument_keys: Object.freeze(new Set(raw.forbidden_argument_keys.map((k) => k.toLowerCase()))),
    detect_names: redaction.free_text_names ?? true,
    detect_prose: redaction.free_text_health_and_addresses ?? true,
    four_eyes_refund_above_ore: fourEyes.refund_above_ore == null ? null : int(fourEyes.refund_above_ore),
    four_eyes_tools: Object.freeze(new Set(fourEyes.tools || [])),
  });
}

/** 500000 -> "DKK 5,000.00" (for display to humans only). */
export function formatDkk(ore) {
  const sign = ore < 0 ? "-" : "";
  const abs = Math.abs(ore);
  const kr = Math.floor(abs / 100), o = abs % 100;
  return `${sign}DKK ${kr.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",")}.${String(o).padStart(2, "0")}`;
}
