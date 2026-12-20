// poolicy: a deterministic barrier between an AI agent, sensitive data and production actions.
// The core in JavaScript: the same rules as the Python package, tested against the same cases
// (testdata/vectors.json in the repository). No dependencies.

export { Vault, UnknownTokenError, PATTERNS as REDACTION_PATTERNS, TOKEN_RE } from "./redaction.js";
export { detect as detectNames } from "./names.js";
export { detect as detectSensitive } from "./sensitive.js";
export { AuditLog, GENESIS, pythonJson, entryHash } from "./audit.js";
export { scan as scanTaint } from "./taint.js";
export { loadPolicy, formatDkk, DEFAULT_POLICY_PATH } from "./policy.js";
export { evaluateRefund } from "./guardrail.js";
export { falseClaims, claimsRefund, sentences } from "./claims.js";
