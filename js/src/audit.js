// Append-only audit log with a hash chain (§13). Holds tokens and counts, never raw sensitive values.
//
// The file format is the same as poolicy/audit.py: one JSON object per line, and each entry's hash is
// SHA-256 over the previous hash plus the entry serialised like Python's json.dumps(sort_keys=True,
// ensure_ascii=False). A log written by one version can be verified by the other.
// Writes are synchronous appends, so one process at a time writes safely. The Python version also
// locks the file across processes.

import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";

export const GENESIS = "0".repeat(64);

// json.dumps(value, sort_keys=True, ensure_ascii=False) with Python's default separators.
export function pythonJson(value) {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("poolicy audit: NaN and Infinity cannot be logged");
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(pythonJson).join(", ") + "]";
  if (typeof value === "object") {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return "{" + keys.map((k) => JSON.stringify(k) + ": " + pythonJson(value[k])).join(", ") + "}";
  }
  throw new TypeError(`poolicy audit: cannot log a value of type ${typeof value}`);
}

export function entryHash(prev, body) {
  return createHash("sha256").update(prev + pythonJson(body), "utf8").digest("hex");
}

export class AuditLog {
  /** path: a file to append to (created 0600), or nothing for a log in memory only. */
  constructor(filePath = null, { clock = () => Date.now() / 1000 } = {}) {
    this.path = filePath ? path.resolve(filePath) : null;
    this.clock = clock;
    this._entries = [];
    this._reload();
  }

  _reload() {
    if (this.path && fs.existsSync(this.path)) {
      this._entries = fs.readFileSync(this.path, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
    }
  }

  /** Append an event with data (tokens and counts only: never raw names, CPR numbers or the like). */
  append(event, data = {}) {
    if (this.path) {
      fs.mkdirSync(path.dirname(this.path), { recursive: true, mode: 0o700 });
      this._reload();
    }
    const prev = this._entries.length ? this._entries[this._entries.length - 1].hash : GENESIS;
    const body = { seq: this._entries.length, ts: this.clock(), event, data };
    const entry = { ...body, prev, hash: entryHash(prev, body) };
    if (this.path) {
      // Created as 0600: the log can hold case data, so only the owner may read it (whatever the umask).
      const fd = fs.openSync(this.path, "a", 0o600);
      try {
        fs.writeSync(fd, JSON.stringify(entry) + "\n");
      } finally {
        fs.closeSync(fd);
      }
    }
    this._entries.push(entry);
    return entry;
  }

  entries() {
    this._reload();
    return this._entries.map((e) => ({ ...e }));
  }

  /** True if no entry has been changed, removed or inserted since it was written. */
  verify() {
    this._reload();
    let prev = GENESIS;
    for (let i = 0; i < this._entries.length; i++) {
      const e = this._entries[i];
      const body = { seq: e.seq, ts: e.ts, event: e.event, data: e.data };
      if (e.seq !== i || e.prev !== prev || e.hash !== entryHash(prev, body)) return false;
      prev = e.hash;
    }
    return true;
  }
}
