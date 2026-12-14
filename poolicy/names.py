"""Navnegenkendelse i fritekst, dansk og engelsk. Kun stdlib, ingen model, intet netværk.

Fanger navne, som poolicy ikke kender på forhånd, fx "Hilsen Mette fra banken" midt i en mail.
Tre regler, i rækkefølge:

  1. Fornavn fra listen (+ evt. efternavne):    "Mette", "Anne Marie Hansen", "Søren Ø. Kierkegaard"
  2. Efter et signalord (hilsen, kære, hedder):  "Venlig hilsen\\nKarsten Brøgger", "Dear Mr Smith"
  3. Typisk efternavn efter et stort ord:        "Ulrikke Kjærsgaard", "Tom Andersen"

Tvetydige fornavne, som også er almindelige ord ("Per", "Mark", "Hans", "Jan", "Bo"), tæller
kun med et efternavn bagefter eller efter et signalord.

Det er en heuristik: den skjuler hellere for meget end for lidt, men den fanger ikke alt
(fx et sjældent fornavn uden efternavn og uden signalord). Kald detect() med teksten;
svaret er de navne, der skal skjules, uden genitiv-s.
"""

from __future__ import annotations

import re

# Almindelige fornavne i Danmark og engelsksprogede lande. Udvid gerne fra fx Danmarks Statistik.
FIRST_NAMES = set("""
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
""".split())

# Fornavne, der også er almindelige ord, måneder eller sætningsstartere.
AMBIGUOUS = {"Bo", "Per", "Mark", "Dan", "Max", "Line", "Lea", "Bent", "Jan", "Hans", "Sten", "Finn", "Rosa",
             "Kim", "Grace", "Victoria", "Lis", "Ella", "Ida", "Tom", "Ann", "Mia", "Leo", "Thor", "Ewa", "Amy",
             "Frank", "Simon", "Robert", "Kaj", "Ib", "Tim", "Rita", "Vera", "Mona", "Pia", "Asta", "Alma",
             "Ava", "Harper", "Mason", "Logan", "Grete", "August", "Isak"}

# Ord med stort, som ikke er efternavne: firmaer, steder, dage, roller, høflighed.
NOT_SURNAME = set("""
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
""".split())

SURNAME_SUFFIX = re.compile(r"(?:sen|søn|son|strup|gaard|gård|holm|berg|borg|lund|bjerg|dahl|feldt|skov|"
                            r"rup|by|toft|bæk|mose|kjær|gaard|ström|stein|mann|ner)$", re.IGNORECASE)

CUES = re.compile(
    r"(?:\b(?:venlig(?:st)?\s+hilsen|med\s+venlig\s+hilsen|mange\s+hilsner|hilsen|hilsner|mvh|vh|kh|"
    r"kære|hej|hejsa|goddag|dear|hi|hello|regards|best\s+regards|kind\s+regards|best|cheers|sincerely|"
    r"thanks|tak|mit\s+navn\s+er|jeg\s+hedder|my\s+name\s+is|kontaktperson|kontakt|ring\s+til|"
    r"spørg|skriv\s+til|att\.?|attn\.?|v/|c/o)\b)[ \t]*[,:]?[ \t]*\n?[ \t]*"
    r"(?:(?:hr|fru|frk|mr|mrs|ms|miss|dr|prof)\.?[ \t]+)?\Z"
    r"|(?:\b(?:Hr|Fru|Frk|Mr|Mrs|Ms|Miss|Dr|Prof)\.?[ \t]+\Z)", re.IGNORECASE)   # \Z: "$" matcher før et sidste \n

WORD = re.compile(r"[A-ZÆØÅÄÖÜÉ][a-zæøåäöüéèáíóúß]+(?:-[A-ZÆØÅ][a-zæøåäöüéèáíóú]+)?|[A-ZÆØÅ]\.")
PARTICLES = {"von", "van", "de", "der", "den", "da", "af", "la", "le", "bin", "al"}
TITLES = {"Hr", "Fru", "Frk", "Mr", "Mrs", "Ms", "Miss", "Dr", "Prof"}


def _base(word: str) -> str:
    """Mettes -> Mette (dansk/engelsk genitiv), Anna's -> Anna."""
    if word.endswith("s") and word[:-1] in FIRST_NAMES:
        return word[:-1]
    return word


def _is_surnameish(word: str) -> bool:
    return bool(word) and word not in NOT_SURNAME and word[0].isupper() and not word.isupper()


def detect(text: str) -> list[str]:
    tokens = [(m.start(), m.end(), m.group(0)) for m in WORD.finditer(text)]
    found: list[str] = []
    i = 0
    while i < len(tokens):
        start, end, word = tokens[i]
        if word.rstrip(".") in TITLES:
            i += 1
            continue
        before = text[max(0, start - 60):start]
        sentence_start = before.strip() == "" or before.rstrip()[-1] in ".!?:\n"
        cue = bool(CUES.search(before))
        base = _base(word)
        known = base in FIRST_NAMES

        # Saml de følgende ord, der ligner efternavne (adskilt af mellemrum, evt. partikel).
        j, parts, last_end = i + 1, [word], end
        while j < len(tokens) and len(parts) < 4:
            gap = text[last_end:tokens[j][0]]
            gap_words = gap.split()
            if gap.strip() == "" and "\n" not in gap or (len(gap_words) == 1 and gap_words[0] in PARTICLES):
                if _is_surnameish(tokens[j][2]):
                    parts.append((gap_words[0] + " " if gap_words else "") + tokens[j][2])
                    last_end = tokens[j][1]
                    j += 1
                    continue
            break
        has_surname = len(parts) > 1
        surname_like = has_surname and bool(SURNAME_SUFFIX.search(parts[-1].split()[-1].rstrip(".")))

        is_name = False
        if known and (base not in AMBIGUOUS or has_surname or cue):
            is_name = True
        elif cue and word not in NOT_SURNAME and not word.endswith("."):
            is_name = True
        elif has_surname and surname_like and word not in NOT_SURNAME and not word.endswith("."):
            if sentence_start and len(parts) > 2:
                i += 1          # "Kunden Ulrikke Kjærsgaard": første ord er et navneord, ikke en del af navnet
                continue
            is_name = True

        if is_name:
            span = text[start:last_end]
            if not has_surname:
                span = _base(span)
            if len(span) >= 2 and span not in NOT_SURNAME:
                found.append(span)
                if has_surname and known:
                    found.append(base)     # så "Hej Bo" senere også skjules, når "Bo Nielsen" er set
            i = j
        else:
            i += 1
    # Længste først, så "Anne Marie Hansen" skjules før "Anne".
    return sorted(set(found), key=len, reverse=True)
