"""Sensitive content in prose: health information and addresses. Danish and English. Stdlib only, no model.

The regexes in redaction.py catch structured data (CPR, card, IBAN ...), and names.py catches names.
This file catches two more things that often appear in the middle of a customer email:

  ADDRESS  "Skovvej 3, 2. th., 8000 Aarhus C", "Nørregade 12B", "221B Baker Street"
  HEALTH   "sygemeldt", "kræft", "gravid", "indlagt på hospitalet", "depression", "diabetes" ...

Health information is a special category under GDPR art. 9. Only the word itself is hidden, so
the model still understands the context: "I am [[HEALTH_1]] and cannot pay on time."

It is a heuristic like names.py: it cannot see every paraphrase ("my heart is not doing well")
and does not catch rare diagnoses that are not on the list. The list can be extended.
"""

from __future__ import annotations

import re

_STREET_SUFFIX = (r"(?:vej|gade|allé|alle|stræde|plads|torv|vænge|vænget|parken|park|haven|have|bakken|bakke|"
                  r"høj|højen|vang|vangen|toften|toft|stien|sti|boulevard|kaj|dalen|dal|engen|eng|lund|lunden|"
                  r"skoven|marken|bro|broen|holm|gården|gård|hegn|løkke|mark|tofte)")

ADDRESS = [
    # Danish: Skovvej 3 / Nørre Allé 12B, 2. th. / Gl. Kongevej 4, st. tv. [, 8000 Aarhus C]
    re.compile(r"\b(?:[A-ZÆØÅ][a-zæøåé]+\.?\s+){0,2}(?:[A-ZÆØÅ][a-zæøåé]*" + _STREET_SUFFIX +
               r"|Allé|Alle|Gade|Vej|Plads|Torv|Stræde|Boulevard|Vænge|Park|Have|Bakke)" +
               r"\s+\d{1,4}\s?[A-Za-z]?(?:,?\s*(?:st|kl|\d{1,2})\.?\s*(?:th|tv|mf|\d{1,3})?\.?)?"
               r"(?:,?\s*\d{4}\s+[A-ZÆØÅ][a-zæøåé]+(?:\s+[A-ZÆØÅ]\b|\s+[A-ZÆØÅ][a-zæøåé]+)?)?"),
    # Whatever follows "adresse:" / "address:", e.g. "8000 Aarhus C"
    re.compile(r"(?<=\b(?:adresse|address):\s)[^\n]{3,60}", re.IGNORECASE),
    # English: 221B Baker Street / 10 Downing St
    re.compile(r"\b\d{1,5}[A-Za-z]?\s+(?:[A-Z][a-z]+\s+){1,3}(?:Street|St|Road|Rd|Avenue|Ave|Lane|Ln|Drive|Dr|"
               r"Close|Way|Court|Ct|Place|Pl|Square|Sq|Terrace|Gardens|Crescent|Boulevard|Blvd)\b\.?"),
]

# Health terms. Word stems, so inflections are included (sygemeldt/sygemelding/sygemeldte).
HEALTH_TERMS = [
    # Danish
    r"sygemeld\w*", r"syg(?:dom\w*)?", r"langtidssyg\w*", r"kræft\w*", r"cancer\w*", r"kemo\w*", r"stråleterapi",
    r"diabet\w*", r"sukkersyg\w*", r"depressi\w*", r"angst\w*", r"stresssygemeld\w*", r"udbrændt",
    r"psykiatri\w*", r"psykisk\w* syg\w*", r"psykolog\w*", r"skizofren\w*", r"bipolar\w*", r"adhd", r"autis\w*",
    r"gravid\w*", r"graviditet\w*", r"barsel\w*", r"abort\w*", r"fertilitet\w*", r"fertilitetsbehandling\w*",
    r"indlagt", r"indlæggelse\w*", r"hospital(?:et|er|erne)?", r"sygehus(?:et|e|ene)?", r"opereret", r"operationen", r"genoptræning\w*",
    r"hjerteanfald\w*", r"blodprop\w*", r"hjerneblødning\w*", r"apopleksi", r"sclerose", r"epilepsi\w*",
    r"demens\w*", r"alzheimer\w*", r"parkinson\w*", r"hiv", r"aids", r"hepatitis", r"misbrug\w*", r"alkoholiker\w*",
    r"afvænning\w*", r"handicap\w*", r"lægeerklæring\w*", r"diagnose[nr]?", r"medicin(?:en)?", r"terminalt? syg\w*",
    r"dødssyg\w*", r"spiseforstyrrelse\w*", r"anoreksi", r"selvmord\w*",
    # English
    r"sick leave", r"illness\w*", r"cancer", r"chemo\w*", r"diabet\w*", r"depress(?:ion|ed)", r"anxiety",
    r"pregnan\w*", r"maternity leave", r"miscarriage\w*", r"hospitali[sz]ed", r"in hospital", r"surgery",
    r"heart attack", r"stroke", r"dementia", r"alzheimer\w*", r"epilep\w*", r"addiction", r"rehab",
    r"disabilit\w*", r"diagnos\w*", r"medication", r"terminally ill", r"mental health", r"suicid\w*",
]
HEALTH = re.compile(r"(?<!\w)(?:" + "|".join(HEALTH_TERMS) + r")(?!\w)", re.IGNORECASE)

# Words from the list that are also used about other things than health: only with a personal pronoun nearby.
_AMBIGUOUS = re.compile(r"^(?:syg|hospital\w*|sygehus\w*|medicin\w*|diagnose\w*|stroke|surgery|rehab|barsel\w*|"
                        r"diagnos\w*|medication|handicap\w*|disabilit\w*)$",
                        re.IGNORECASE)
# "vi/vores/we/our" are left out: "We sell medicine" is about the company, not a person.
_PERSONAL = re.compile(r"\b(jeg|mig|min|mit|mine|han|hun|ham|hende|hans|hendes|min mand|min kone|"
                       r"barn|søn|datter|mor|far|me|my|he|she|him|her|his|husband|wife|son|daughter|"
                       r"mother|father)\b|\bI\b", re.IGNORECASE)


def detect(text: str) -> list[tuple[str, str]]:
    """[(value, kind)] to hide. Kind is ADDRESS or HEALTH. Longest first."""
    found: dict[str, str] = {}
    for pat in ADDRESS:
        for m in pat.finditer(text):
            v = m.group(0).strip(" ,.")
            if len(v) >= 5:
                found[v] = "ADDRESS"
    for m in HEALTH.finditer(text):
        word = m.group(0)
        if _AMBIGUOUS.match(word):
            window = text[max(0, m.start() - 50):m.end() + 50]
            if not _PERSONAL.search(window):
                continue
        found.setdefault(word, "HEALTH")
    return sorted(found.items(), key=lambda kv: len(kv[0]), reverse=True)
