// Sensitive content in prose: health information and addresses. Danish and English. No dependencies, no model.
//
// The regexes in redaction.js catch structured data (CPR, card, IBAN ...), and names.js catches names.
// This file catches two more things that often appear in the middle of a customer email:
//
//   ADDRESS  "Skovvej 3, 2. th., 8000 Aarhus C", "Nørregade 12B", "221B Baker Street"
//   HEALTH   "sygemeldt", "kræft", "gravid", "indlagt på hospitalet", "depression", "diabetes" ...
//
// Health information is a special category under GDPR art. 9. Only the word itself is hidden, so
// the model still understands the context: "I am [[HEALTH_1]] and cannot pay on time."
// JavaScript port of poolicy/sensitive.py: keep the lists in step with it.

import { py, strip } from "./pyre.js";

const STREET_SUFFIX = String.raw`(?:vej|gade|allé|alle|stræde|plads|torv|vænge|vænget|parken|park|haven|have|bakken|bakke|` +
  String.raw`høj|højen|vang|vangen|toften|toft|stien|sti|boulevard|kaj|dalen|dal|engen|eng|lund|lunden|` +
  String.raw`skoven|marken|bro|broen|holm|gården|gård|hegn|løkke|mark|tofte)`;

export const ADDRESS = [
  // Danish: Skovvej 3 / Nørre Allé 12B, 2. th. / Gl. Kongevej 4, st. tv. [, 8000 Aarhus C]
  py(String.raw`\b(?:[A-ZÆØÅ][a-zæøåé]+\.?\s+){0,2}(?:[A-ZÆØÅ][a-zæøåé]*` + STREET_SUFFIX +
    String.raw`|Allé|Alle|Gade|Vej|Plads|Torv|Stræde|Boulevard|Vænge|Park|Have|Bakke)` +
    String.raw`\s+\d{1,4}\s?[A-Za-z]?(?:,?\s*(?:st|kl|\d{1,2})\.?\s*(?:th|tv|mf|\d{1,3})?\.?)?` +
    String.raw`(?:,?\s*\d{4}\s+[A-ZÆØÅ][a-zæøåé]+(?:\s+[A-ZÆØÅ]\b|\s+[A-ZÆØÅ][a-zæøåé]+)?)?`, "g"),
  // Whatever follows "adresse:" / "address:", e.g. "8000 Aarhus C"
  py(String.raw`(?<=\b(?:adresse|address):\s)[^\n]{3,60}`, "gi"),
  // English: 221B Baker Street / 10 Downing St
  py(String.raw`\b\d{1,5}[A-Za-z]?\s+(?:[A-Z][a-z]+\s+){1,3}(?:Street|St|Road|Rd|Avenue|Ave|Lane|Ln|Drive|Dr|` +
    String.raw`Close|Way|Court|Ct|Place|Pl|Square|Sq|Terrace|Gardens|Crescent|Boulevard|Blvd)\b\.?`, "g"),
];

// Health terms. Word stems, so inflections are included (sygemeldt/sygemelding/sygemeldte).
export const HEALTH_TERMS = [
  // Danish
  String.raw`sygemeld\w*`, String.raw`syg(?:dom\w*)?`, String.raw`langtidssyg\w*`, String.raw`kræft\w*`, String.raw`cancer\w*`, String.raw`kemo\w*`, "stråleterapi",
  String.raw`diabet\w*`, String.raw`sukkersyg\w*`, String.raw`depressi\w*`, String.raw`angst\w*`, String.raw`stresssygemeld\w*`, "udbrændt",
  String.raw`psykiatri\w*`, String.raw`psykisk\w* syg\w*`, String.raw`psykolog\w*`, String.raw`skizofren\w*`, String.raw`bipolar\w*`, "adhd", String.raw`autis\w*`,
  String.raw`gravid\w*`, String.raw`graviditet\w*`, String.raw`barsel\w*`, String.raw`abort\w*`, String.raw`fertilitet\w*`, String.raw`fertilitetsbehandling\w*`,
  "indlagt", String.raw`indlæggelse\w*`, "hospital(?:et|er|erne)?", "sygehus(?:et|e|ene)?", "opereret", "operationen", String.raw`genoptræning\w*`,
  String.raw`hjerteanfald\w*`, String.raw`blodprop\w*`, String.raw`hjerneblødning\w*`, "apopleksi", "sclerose", String.raw`epilepsi\w*`,
  String.raw`demens\w*`, String.raw`alzheimer\w*`, String.raw`parkinson\w*`, "hiv", "aids", "hepatitis", String.raw`misbrug\w*`, String.raw`alkoholiker\w*`,
  String.raw`afvænning\w*`, String.raw`handicap\w*`, String.raw`lægeerklæring\w*`, "diagnose[nr]?", "medicin(?:en)?", String.raw`terminalt? syg\w*`,
  String.raw`dødssyg\w*`, String.raw`spiseforstyrrelse\w*`, "anoreksi", String.raw`selvmord\w*`,
  // English
  "sick leave", String.raw`illness\w*`, "cancer", String.raw`chemo\w*`, String.raw`diabet\w*`, "depress(?:ion|ed)", "anxiety",
  String.raw`pregnan\w*`, "maternity leave", String.raw`miscarriage\w*`, "hospitali[sz]ed", "in hospital", "surgery",
  "heart attack", "stroke", "dementia", String.raw`alzheimer\w*`, String.raw`epilep\w*`, "addiction", "rehab",
  String.raw`disabilit\w*`, String.raw`diagnos\w*`, "medication", "terminally ill", "mental health", String.raw`suicid\w*`,
];
const HEALTH = py(String.raw`(?<!\w)(?:` + HEALTH_TERMS.join("|") + String.raw`)(?!\w)`, "gi");

// Words from the list that are also used about other things than health: only with a personal pronoun nearby.
const AMBIGUOUS = py(String.raw`^(?:syg|hospital\w*|sygehus\w*|medicin\w*|diagnose\w*|stroke|surgery|rehab|barsel\w*|` +
  String.raw`diagnos\w*|medication|handicap\w*|disabilit\w*)$`, "i");
// "vi/vores/we/our" are left out: "We sell medicine" is about the company, not a person.
const PERSONAL = py(String.raw`\b(jeg|mig|min|mit|mine|han|hun|ham|hende|hans|hendes|min mand|min kone|` +
  String.raw`barn|søn|datter|mor|far|me|my|he|she|him|her|his|husband|wife|son|daughter|` +
  String.raw`mother|father)\b|\bI\b`, "i");

/** [[value, kind]] to hide. Kind is ADDRESS or HEALTH. Longest first. */
export function detect(text) {
  const found = new Map();
  for (const pat of ADDRESS) {
    for (const m of text.matchAll(pat)) {
      const v = strip(m[0], " ,.");
      if (v.length >= 5) found.set(v, "ADDRESS");
    }
  }
  for (const m of text.matchAll(HEALTH)) {
    const word = m[0];
    if (AMBIGUOUS.test(word)) {
      const window = text.slice(Math.max(0, m.index - 50), m.index + word.length + 50);
      if (!PERSONAL.test(window)) continue;
    }
    if (!found.has(word)) found.set(word, "HEALTH");
  }
  return [...found.entries()].sort((a, b) => b[0].length - a[0].length);
}
