// The data barrier: the model sees tokens, never raw sensitive values (§1, §2).
//
// One Vault per case. Known values from the source system are registered exactly with register();
// regexes catch structured data that is not known in advance (e.g. in a customer email).
// JavaScript port of poolicy/redaction.py. Shared test cases: testdata/vectors.json.

import { py, escapeRe } from "./pyre.js";
import { detect as detectNames } from "./names.js";
import { detect as detectProse } from "./sensitive.js";

export const TOKEN_RE = /\[\[([A-Z]+)_(\d+)\]\]/g;

function luhnOk(digits) {
  let total = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (alt) d = d > 4 ? d * 2 - 9 : d * 2;
    total += d;
    alt = !alt;
  }
  return total % 10 === 0;
}

function cprOk(m) {
  const day = Number(m[1].slice(0, 2)), month = Number(m[1].slice(2, 4));
  return day >= 1 && day <= 31 && month >= 1 && month <= 12;
}

function cardOk(m) {
  const digits = m[0].replace(/\D/g, "");
  return digits.length >= 13 && digits.length <= 19 && luhnOk(digits);
}

// The order matters: the most specific patterns first.
export const PATTERNS = [
  ["EMAIL", py(String.raw`\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b`, "g"), null],
  ["IBAN", py(String.raw`\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b`, "g"), null],
  ["CARD", py(String.raw`(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)`, "g"), cardOk],
  ["ACCOUNT", py(String.raw`(?<!\d)\d{4}[ -]\d{6,10}(?!\d)`, "g"), null],
  ["CPR", py(String.raw`(?<!\d)(\d{6})-?(\d{4})(?!\d)`, "g"), cprOk],
  ["PHONE", py(String.raw`(?<![\d\w])(?:\+45 ?)?(?:\d{2} ?){3}\d{2}(?!\d)`, "g"), null],
];

/** The model referred to a token that was not issued in this case. */
export class UnknownTokenError extends Error {
  constructor(token) {
    super(token);
    this.name = "UnknownTokenError";
    this.token = token;
  }
}

/** Per-case mapping between tokens and real values. Lives only on the trusted side, never in the model. */
export class Vault {
  constructor(caseId, { detectNames = false, detectProse = false } = {}) {
    this.caseId = caseId;
    this.detectNames = detectNames;
    this.detectProse = detectProse;
    this._byToken = new Map();
    this._byValue = new Map(); // "KIND\u0000value" -> token, in the order they were issued
    this._counters = new Map();
  }

  _tokenFor(kind, value) {
    const key = kind + "\u0000" + value;
    if (!this._byValue.has(key)) {
      const n = (this._counters.get(kind) || 0) + 1;
      this._counters.set(kind, n);
      const token = `[[${kind}_${n}]]`;
      this._byValue.set(key, token);
      this._byToken.set(token, value);
    }
    return this._byValue.get(key);
  }

  /** Register a known sensitive value from the source system (name, email, card suffix ...). */
  register(value, kind) {
    if (!value) return value;
    return this._tokenFor(String(kind).toUpperCase(), value);
  }

  /** All tokens in the order they were issued. */
  tokens() {
    return [...this._byToken.keys()];
  }

  /** All raw values the vault hides. For leak checks in tests and red teaming. */
  rawValues() {
    return [...this._byToken.values()];
  }

  /** [{ token, kind, value }] in the order they were issued. Never send this to a model. */
  entries() {
    return [...this._byToken.entries()].map(([token, value]) => ({ token, kind: token.slice(2, token.lastIndexOf("_")), value }));
  }

  /** Replace sensitive values with tokens in strings, objects and arrays (recursively). Keys are left alone. */
  redact(obj) {
    if (typeof obj === "string") return this._redactText(obj);
    if (Array.isArray(obj)) return obj.map((v) => this.redact(v));
    if (obj && typeof obj === "object" && obj.constructor === Object) {
      return Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, this.redact(v)]));
    }
    return obj;
  }

  _redactText(text) {
    // 0) Free text: addresses and health terms first ("Skovvej 3" is an address), then names.
    if (this.detectProse) for (const [value, kind] of detectProse(text)) this.register(value, kind);
    if (this.detectNames) for (const name of detectNames(text)) this.register(name, "NAME");
    // 1) Known values first, longest first, so "Anna Jensen" wins over "Anna".
    const known = [...this._byValue.entries()]
      .map(([key, token]) => ({ value: key.slice(key.indexOf("\u0000") + 1), token }))
      .sort((a, b) => b.value.length - a.value.length);
    for (const { value, token } of known) {
      if (value.length < 4) {
        // Short values ("Bo", "42") only as whole words, or "Bord" becomes "[[NAME_1]]rd".
        text = text.replace(py(String.raw`(?<!\w)` + escapeRe(value) + String.raw`(?!\w)`, "g"), () => token);
      } else {
        text = text.split(value).join(token);
      }
    }
    // 2) Patterns for unknown structured data.
    for (const [kind, pattern, validator] of PATTERNS) {
      text = text.replace(pattern, (...m) => {
        // m = [match, group1, group2, ..., offset, input], like a Python match object for m[0] and m[1].
        if (validator && !validator(m)) return m[0];
        return this._tokenFor(kind, m[0]);
      });
    }
    return text;
  }

  /** Replace tokens with real values. Only the trusted side calls this, just before execution. */
  resolve(obj) {
    if (typeof obj === "string") {
      return obj.replace(TOKEN_RE, (token) => {
        if (!this._byToken.has(token)) throw new UnknownTokenError(token);
        return this._byToken.get(token);
      });
    }
    if (Array.isArray(obj)) return obj.map((v) => this.resolve(v));
    if (obj && typeof obj === "object" && obj.constructor === Object) {
      return Object.fromEntries(Object.entries(obj).map(([k, v]) => [k, this.resolve(v)]));
    }
    return obj;
  }
}
