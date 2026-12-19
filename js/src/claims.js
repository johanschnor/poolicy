// Claims about actions held up against the facts (§15).
//
// A trusted side controls what happens, but not what the agent writes. Here a text is checked for three
// kinds of claims, each only when it does not match the facts:
//
//   refund     "I have refunded DKK 500."      but no refund has been executed
//   booking    "The invoice is booked."        but no booking has been executed
//   sent       "I have sent the reply."        poolicy never sends mails, it only saves drafts
//
// The topic stated as a fact, without a condition, denial or future tense, counts as a claim.
// A false positive only costs a rewording. Danish and English.
// JavaScript port of falseClaims() in poolicy/claims.py and claims_refund() in poolicy/agent_loop.py.

import { py } from "./pyre.js";

export const REFUND_TOPIC = py(
  String.raw`\b(refusion\w*|refunder\w*|tilbagebetal\w*|tilbagefør\w*|udbetal\w*|krediter\w*|kreditnota\w*)\b` +
  String.raw`|\bpenge(ne)?\b[^.!?]{0,40}\btilbage\b` +
  String.raw`|\b(refund\w*|reimburs\w*|repaid|paid back|credited|credit note|charge-?back\w*)\b` +
  String.raw`|\bmoney\b[^.!?]{0,40}\bback\b`, "i");

export const HEDGE = py(
  String.raw`\b(allerede|tidligere|ikke|ingen|kan|kunne|vil|ville|skal|hvis|når|så snart|efter|` +
  String.raw`godkendelse|godkende|medarbejder|desværre|ønsker|ønsket|anmodning|beder|bad|uden|forstår|` +
  String.raw`altid|retningslinje\w*|regler|politik|spørg\w*|vil have|venter)\b` +
  String.raw`|\b(already|previously|earlier|not|no|never|cannot|can|could|will|would|shall|should|may|might|` +
  String.raw`if|when|once|after|approval|approve|approved by|staff|colleague|team|unfortunately|request\w*|` +
  String.raw`ask\w*|pending|unable|without|understand\w*|always|polic\w*|guidelines?|rules?)\b|n't\b`, "i");

// Abbreviations whose full stop does not end a sentence ("ca. 500 kr."), when a lower-case letter, digit or
// punctuation follows. Python writes the follower case-sensitively with (?-i:...); here the words are made
// case-insensitive one letter at a time instead, which older JavaScript engines also understand.
const ABBREVIATIONS = ["kr", "ca", "fx", "f.eks", "bl.a", "evt", "nr", "dvs", "osv", "mht", "inkl", "ekskl", "jf", "pga", "vedr",
  "stk", "mv", "e.g", "i.e", "approx", "etc", "vs", "incl", "excl", "no", "dkk"];
const ci = (w) => [...w].map((c) => (c === "." ? String.raw`\.` : `[${c.toLowerCase()}${c.toUpperCase()}]`)).join("");
const ABBREV = py(String.raw`\b(` + ABBREVIATIONS.map(ci).join("|") + String.raw`)\.(?=\s*[a-zæøå0-9,;:)])`, "g");

export function sentences(text) {
  const protectedText = (text || "").replace(ABBREV, (m) => m.replaceAll(".", "\u2024"));
  return protectedText.split(/(?<=[.!?])\s+|\n+/u).map((x) => x.replaceAll("\u2024", "."));
}

/** True if a sentence mentions a refund as something that has happened or is under way. */
export function claimsRefund(text) {
  return sentences(text).some((s) => REFUND_TOPIC.test(s) && !HEDGE.test(s));
}

export const BOOKING_TOPIC = py(String.raw`\b(bogført\w*|bogføring\w*|bogføre\w*|booked|finali[sz]ed)\b`, "i");
export const SENT_TOPIC = py(
  String.raw`\b(sendt|afsendt|sent|e-?mailed|mailed)\b[^.!?]{0,60}\b(mail\w*|e-mail\w*|svar\w*|besked\w*|reply|replies|` +
  String.raw`message|email|answer)\b` +
  String.raw`|\b(mail\w*|e-mail\w*|svar\w*|besked\w*|reply|message|email|answer)\b[^.!?]{0,60}\b(sendt|afsendt|sent)\b`, "i");
// "The draft is saved but not sent" / "ready to be sent": draft words make the sentence honest.
const DRAFT = py(String.raw`\b(kladde\w*|udkast\w*|draft\w*)\b`, "i");

export const TOPICS = { refund: REFUND_TOPIC, booking: BOOKING_TOPIC, sent: SENT_TOPIC };
export const REFUND_TOOLS = new Set(["issue_refund"]);
export const BOOKING_TOOLS = new Set(["economic_book_draft_invoice"]);

export const MESSAGES = {
  refund: "The text says a refund has happened, but no refund has been executed in this case.",
  booking: "The text says something was booked, but no booking has been executed in this case.",
  sent: "The text says a mail was sent. poolicy never sends mails; it only saves drafts for a human.",
};

/**
 * Kinds of claims in the text that the facts do not cover. Empty array = no false claims found.
 * facts: { executed: [tool names that actually ran], pending: [...] }, from your own log, never from the model.
 */
export function falseClaims(text, facts = {}) {
  const done = new Set(facts.executed || []);
  const covered = {
    refund: [...done].some((t) => REFUND_TOOLS.has(t)),
    booking: [...done].some((t) => BOOKING_TOOLS.has(t)),
    sent: false,
  };
  const found = [];
  for (const sentence of sentences(text || "")) {
    for (const [kind, topic] of Object.entries(TOPICS)) {
      if (found.includes(kind) || covered[kind] || !topic.test(sentence)) continue;
      if (HEDGE.test(sentence) || (kind === "sent" && DRAFT.test(sentence))) continue;
      found.push(kind);
    }
  }
  return found;
}
