// Name detection in free text, Danish and English. No dependencies, no model, no network.
//
// Catches names poolicy does not know in advance, e.g. "Hilsen Mette fra banken" in the middle of a mail.
// Three rules, in order:
//
//   1. First name from the list (+ any surnames):  "Mette", "Anne Marie Hansen", "Søren Ø. Kierkegaard"
//   2. After a cue word (regards, dear, my name is): "Venlig hilsen\nKarsten Brøgger", "Dear Mr Smith"
//   3. Typical surname after a capitalised word:     "Ulrikke Kjærsgaard", "Tom Andersen"
//
// Ambiguous first names that are also common words ("Per", "Mark", "Hans", "Jan", "Bo") only count
// with a surname after them or after a cue word.
//
// It is a heuristic: it would rather hide too much than too little, but it does not catch everything.
// JavaScript port of poolicy/names.py: keep the lists and rules in step with it.

import { py, isUpper, splitWords, rstrip, WHITESPACE } from "./pyre.js";

// Common first names in Denmark and English-speaking countries. Extend freely, e.g. from Statistics Denmark.
export const FIRST_NAMES = new Set(splitWords(`
Aase Agnes Aksel Albert Alberte Alexander Alexandra Alfred Alice Alma Amalie Amanda Andrea Andreas Anders
Anette Anita Anja Ann Anna Anne Annelise Annette Anton Arne Arthur Asger Asta Astrid August Axel
Benedikte Benjamin Bent Bente Birgit Birgitte Birthe Bjarne Bjørn Bo Bodil Britt Brian Bruno
Camilla Carina Carl Caroline Carsten Casper Cecilie Charlotte Christian Christina Christine Christoffer
Clara Claus Connie Conny
Dagmar Dan Daniel Dennis Ditte Dorte Dorthe
Ebbe Edith Egon Ejnar Elias Elin Elisabeth Ella Ellen Elsa Else Emil Emilie Emily Emma Erik Erling Esben
Esther Eva Ewa
Filip Finn Flemming Frank Frederik Frederikke Freja Frida Frode
Gerda Gitte Grete Grethe Gunnar Gustav
Hanna Hanne Hans Harald Hasse Heidi Helena Helene Helga Helle Henning Henny Henrik Holger
Ib Ida Inge Inger Ingrid Irene Isabella Isak
Jacob Jakob Jan Janne Jens Jeppe Jesper Jette Joachim Johan Johanne Johannes John Jonas Jonathan Josefine
Julie Jørgen Jørn Kaj Kamilla Karen Karin Karina Karl Karsten Kasper Katrine Kenneth Kim Kirsten
Kirstine Klaus Knud Kristian Kristina Kristine Kurt
Lars Lasse Laura Lea Leif Lene Leo Lill Lilly Line Linda Lis Lisa Lisbeth Lise Liselotte Lone Lotte
Louise Lucas Lukas
Magnus Maja Malene Malou Malthe Margrethe Maria Marianne Marie Mark Martin Mathias Mathilde Max Merete
Mette Mia Michael Michelle Mikael Mikkel Mille Mogens Mona Morten
Nadia Nanna Naja Niels Nikolaj Nils Nina Noah
Ole Oliver Olivia Oscar Oskar Otto Ove
Palle Patrick Per Pernille Peter Philip Pia Poul Preben
Rasmus Rebecca Rene René Rikke Rita Robert Rolf Rosa Rune Ruth
Sanne Sara Sarah Sebastian Signe Simon Simone Sofia Sofie Solveig Stefan Steen Sten Stine Susanne
Svend Søren Tage Thea Thomas Thor Tim Tina Tobias Tom Tommy Torben Tove Trine Troels
Ulla Ulrik Ulrikke Vagn Valdemar Vera Vibeke Victor Victoria Viggo Vilhelm Villads William Willy
Agnete Benny Erna Jytte Kenny Lillian Margit Ruben Torsten
Abdi Ahmad Ahmed Ali Amir Fatima Hassan Hussein Ibrahim Mohamad Mohammad Mohammed Muhammad Omar Yusuf
Amy Andrew Anthony Ashley Barbara Betty Charles Daniel David Deborah Donald Donna Dorothy Edward
Elizabeth Emily George Grace Helen James Jason Jennifer Jessica Joseph Joshua Karen Kevin Kimberly
Linda Margaret Mary Matthew Melissa Nancy Patricia Paul Richard Ronald Sandra Sharon Steven Susan
Timothy William Olivia Sophia Isabella Ava Charlotte Amelia Harper Evelyn Liam Ethan Mason Logan
`));

// First names that are also common words, months or sentence starters.
export const AMBIGUOUS = new Set(["Bo", "Per", "Mark", "Dan", "Max", "Line", "Lea", "Bent", "Jan", "Hans", "Sten", "Finn", "Rosa",
  "Kim", "Grace", "Victoria", "Lis", "Ella", "Ida", "Tom", "Ann", "Mia", "Leo", "Thor", "Ewa", "Amy",
  "Frank", "Simon", "Robert", "Kaj", "Ib", "Tim", "Rita", "Vera", "Mona", "Pia", "Asta", "Alma",
  "Ava", "Harper", "Mason", "Logan", "Grete", "August", "Isak"]);

// Capitalised words that are not surnames: companies, places, days, roles, courtesy (Danish and English).
export const NOT_SURNAME = new Set(splitWords(`
ApS A/S IVS I/S K/S Bank Banken Kommune Kommunen Region Regionen Danmark Denmark Support Kundeservice Service
Team Teamet Afdeling Salg Sales Økonomi Bogholderi Bogholderiet Customer Ltd Inc Group Holding Company Co
Mandag Tirsdag Onsdag Torsdag Fredag Lørdag Søndag Monday Tuesday Wednesday Thursday Friday Saturday Sunday
Januar Februar Marts April Maj Juni Juli August September Oktober November December
January February March May June July October
Tak Hej Hi Hello Dear Kære Mvh Vh Kh Hilsen Regards Thanks Venlig Best Kind Med Og And Fra From Til To
Jeg Vi Du De Han Hun Det Den Der Her The I You We He She It This That
Ordre Faktura Kunde Order Invoice Refund Refusion
Din Dit Dine Min Mit Mine Vores Jeres Hvad Hvordan Hvornår Hvorfor Hvis Når Kan Vil Skal Må Har Er Bemærk
Venligst Undskyld Desværre Velkommen Godt Mange Alle Allerede Nu Også
Thank Your Our My What How When Why If Can Will Please Note Sorry Unfortunately Welcome Good Many All Just
`));

const SURNAME_SUFFIX = py(String.raw`(?:sen|søn|son|strup|gaard|gård|holm|berg|borg|lund|bjerg|dahl|feldt|skov|` +
  String.raw`rup|by|toft|bæk|mose|kjær|gaard|ström|stein|mann|ner)$`, "i");

const CUES = py(
  String.raw`(?:\b(?:venlig(?:st)?\s+hilsen|med\s+venlig\s+hilsen|mange\s+hilsner|hilsen|hilsner|mvh|vh|kh|` +
  String.raw`kære|hej|hejsa|goddag|dear|hi|hello|regards|best\s+regards|kind\s+regards|best|cheers|sincerely|` +
  String.raw`thanks|tak|mit\s+navn\s+er|jeg\s+hedder|my\s+name\s+is|kontaktperson|kontakt|ring\s+til|` +
  String.raw`spørg|skriv\s+til|att\.?|attn\.?|v/|c/o)\b)[ \t]*[,:]?[ \t]*\n?[ \t]*` +
  String.raw`(?:(?:hr|fru|frk|mr|mrs|ms|miss|dr|prof)\.?[ \t]+)?\Z` +
  String.raw`|(?:\b(?:Hr|Fru|Frk|Mr|Mrs|Ms|Miss|Dr|Prof)\.?[ \t]+\Z)`, "i");

const WORD = /[A-ZÆØÅÄÖÜÉ][a-zæøåäöüéèáíóúß]+(?:-[A-ZÆØÅ][a-zæøåäöüéèáíóú]+)?|[A-ZÆØÅ]\./gu;
const PARTICLES = new Set(["von", "van", "de", "der", "den", "da", "af", "la", "le", "bin", "al"]);
const TITLES = new Set(["Hr", "Fru", "Frk", "Mr", "Mrs", "Ms", "Miss", "Dr", "Prof"]);

/** Mettes -> Mette (Danish/English possessive). */
function base(word) {
  if (word.endsWith("s") && FIRST_NAMES.has(word.slice(0, -1))) return word.slice(0, -1);
  return word;
}

function isSurnameish(word) {
  return Boolean(word) && !NOT_SURNAME.has(word) && isUpper(word[0]) && !isUpper(word);
}

/** Names to hide in the text, without a possessive s. Longest first. */
export function detect(text) {
  const tokens = [...text.matchAll(WORD)].map((m) => [m.index, m.index + m[0].length, m[0]]);
  const found = [];
  let i = 0;
  while (i < tokens.length) {
    const [start, end, word] = tokens[i];
    if (TITLES.has(rstrip(word, "."))) {
      i++;
      continue;
    }
    const before = text.slice(Math.max(0, start - 60), start);
    const trimmed = rstrip(before, WHITESPACE);
    const sentenceStart = trimmed === "" || ".!?:\n".includes(trimmed[trimmed.length - 1]);
    const cue = CUES.test(before);
    const b = base(word);
    const known = FIRST_NAMES.has(b);

    // Collect the following words that look like surnames (separated by spaces, maybe a particle).
    let j = i + 1, lastEnd = end;
    const parts = [word];
    while (j < tokens.length && parts.length < 4) {
      const gap = text.slice(lastEnd, tokens[j][0]);
      const gapWords = splitWords(gap);
      if ((gap.trim() === "" && !gap.includes("\n")) || (gapWords.length === 1 && PARTICLES.has(gapWords[0]))) {
        if (isSurnameish(tokens[j][2])) {
          parts.push((gapWords.length ? gapWords[0] + " " : "") + tokens[j][2]);
          lastEnd = tokens[j][1];
          j++;
          continue;
        }
      }
      break;
    }
    const hasSurname = parts.length > 1;
    const lastWords = splitWords(parts[parts.length - 1]);
    const surnameLike = hasSurname && SURNAME_SUFFIX.test(rstrip(lastWords[lastWords.length - 1], "."));

    let isName = false;
    if (known && (!AMBIGUOUS.has(b) || hasSurname || cue)) {
      isName = true;
    } else if (cue && !NOT_SURNAME.has(word) && !word.endsWith(".")) {
      isName = true;
    } else if (hasSurname && surnameLike && !NOT_SURNAME.has(word) && !word.endsWith(".")) {
      if (sentenceStart && parts.length > 2) {
        i++; // "Kunden Ulrikke Kjærsgaard": the first word is a noun, not part of the name
        continue;
      }
      isName = true;
    }

    if (isName) {
      let span = text.slice(start, lastEnd);
      if (!hasSurname) span = base(span);
      if (span.length >= 2 && !NOT_SURNAME.has(span)) {
        found.push(span);
        if (hasSurname && known) found.push(b); // so "Hej Bo" is also hidden later once "Bo Nielsen" has been seen
      }
      i = j;
    } else {
      i++;
    }
  }
  // Longest first, so "Anne Marie Hansen" is hidden before "Anne".
  return [...new Set(found)].sort((x, y) => y.length - x.length);
}
