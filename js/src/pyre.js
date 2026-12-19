// Python-compatible regular expressions.
//
// poolicy's patterns are written for Python's `re`, where \b and \w understand every letter (æ, ø, å, é ...).
// In JavaScript, \b and \w only know ASCII, so "Søren" would be split at the ø. py() rewrites a Python
// pattern so it behaves the same: \w becomes letters, digits and _, and \b becomes a word boundary built
// from those. Identity escapes that the `u` flag rejects (\" \' ...) lose their backslash.
// The source is kept as close to the Python file as possible, so a rule can be compared line by line.

const W = "\\p{L}\\p{N}_";
const WORD_BOUNDARY = `(?:(?<=[${W}])(?![${W}])|(?<![${W}])(?=[${W}]))`;
const SYNTAX = "^$\\.*+?()[]{}|/-";

export function py(source, flags = "") {
  let out = "";
  let inClass = false;
  for (let i = 0; i < source.length; i++) {
    const c = source[i];
    if (c === "\\") {
      const n = source[i + 1];
      i++;
      if (n === "w") out += inClass ? W : `[${W}]`;
      else if (n === "b" && !inClass) out += WORD_BOUNDARY;
      else if (n === "Z" && !inClass) out += "$"; // without the m flag, $ in JavaScript is only the very end
      else if (/[A-Za-z0-9]/.test(n) || SYNTAX.includes(n)) out += c + n;
      else out += n; // \" \' \& ... are plain characters
      continue;
    }
    if (c === "[" && !inClass) inClass = true;
    else if (c === "]" && inClass) inClass = false;
    out += c;
  }
  return new RegExp(out, "u" + flags);
}

// Python's str.isupper(): at least one cased character, and all cased characters are upper case.
export const isUpper = (s) => s !== s.toLowerCase() && s === s.toUpperCase();

// Python's str.split() without arguments.
export const splitWords = (s) => s.split(/\s+/u).filter(Boolean);

// Python's str.strip(chars) / rstrip(chars).
export function strip(s, chars) {
  let a = 0, b = s.length;
  while (a < b && chars.includes(s[a])) a++;
  while (b > a && chars.includes(s[b - 1])) b--;
  return s.slice(a, b);
}
export function rstrip(s, chars) {
  let b = s.length;
  while (b > 0 && chars.includes(s[b - 1])) b--;
  return s.slice(0, b);
}
export const WHITESPACE = " \t\n\r\f\v\u00a0\u2028\u2029";

// Escape a literal for use inside a RegExp (re.escape).
export const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\/-]/g, "\\$&");
