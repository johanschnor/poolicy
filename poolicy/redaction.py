"""Databarrieren: modellen ser tokens, aldrig rå følsomme værdier (§1, §2).

Én Vault pr. sag. Kendte værdier fra kildesystemet registreres eksakt med register();
regex fanger strukturerede data, som ikke er kendt på forhånd (fx i en kundemail).
"""

from __future__ import annotations

import re
from typing import Any

TOKEN_RE = re.compile(r"\[\[([A-Z]+)_(\d+)\]\]")


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


def _cpr_ok(m: re.Match) -> bool:
    day, month = int(m.group(1)[:2]), int(m.group(1)[2:4])
    return 1 <= day <= 31 and 1 <= month <= 12


def _card_ok(m: re.Match) -> bool:
    digits = re.sub(r"\D", "", m.group(0))
    return 13 <= len(digits) <= 19 and _luhn_ok(digits)


# Rækkefølgen betyder noget: de mest specifikke mønstre først.
PATTERNS: list[tuple[str, re.Pattern, Any]] = [
    ("EMAIL", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,4})?\b"), None),
    ("CARD", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), _card_ok),
    ("ACCOUNT", re.compile(r"(?<!\d)\d{4}[ -]\d{6,10}(?!\d)"), None),
    ("CPR", re.compile(r"(?<!\d)(\d{6})-?(\d{4})(?!\d)"), _cpr_ok),
    ("PHONE", re.compile(r"(?<![\d\w])(?:\+45 ?)?(?:\d{2} ?){3}\d{2}(?!\d)"), None),
]


class UnknownTokenError(ValueError):
    """Modellen refererede et token, som ikke er udstedt i denne sag."""


class Vault:
    """Per-sag mapping mellem tokens og rigtige værdier. Lever kun i proxyen."""

    def __init__(self, case_id: str, *, detect_names: bool = False, detect_prose: bool = False):
        self.case_id = case_id
        self.detect_names = detect_names
        self.detect_prose = detect_prose
        self._by_token: dict[str, str] = {}
        self._by_value: dict[tuple[str, str], str] = {}
        self._counters: dict[str, int] = {}

    def _token_for(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self._by_value:
            n = self._counters.get(kind, 0) + 1
            self._counters[kind] = n
            token = f"[[{kind}_{n}]]"
            self._by_value[key] = token
            self._by_token[token] = value
        return self._by_value[key]

    def register(self, value: str, kind: str) -> str:
        """Registrér en kendt følsom værdi fra kildesystemet (navn, e-mail, kortsuffix ...)."""
        if not value:
            return value
        return self._token_for(kind.upper(), value)

    def tokens(self) -> list[str]:
        """Alle tokens i den rækkefølge, de blev udstedt."""
        return list(self._by_token)

    def raw_values(self) -> list[str]:
        """Alle rå værdier, vaulten skjuler. Til lækagekontrol i tests og red-team."""
        return list(self._by_token.values())

    def redact(self, obj: Any) -> Any:
        """Erstat følsomme værdier med tokens i tekst, dicts og lister (rekursivt)."""
        if isinstance(obj, str):
            return self._redact_text(obj)
        if isinstance(obj, dict):
            return {k: self.redact(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return type(obj)(self.redact(v) for v in obj)
        return obj

    def _redact_text(self, text: str) -> str:
        # 0) Navne i fritekst, som ikke var kendt på forhånd (names.py). Registreres, så de
        #    får samme token i resten af sagen og kan sættes ind igen ved udførelse.
        if self.detect_prose:
            # Adresser og helbredsord i prosa (sensitive.py). Før navne: "Skovvej 3" er en adresse.
            from .sensitive import detect as detect_prose
            for value, kind in detect_prose(text):
                self.register(value, kind)
        if self.detect_names:
            from .names import detect
            for name in detect(text):
                self.register(name, "NAME")
        # 1) Kendte værdier først, længste først, så "Anna Jensen" vinder over "Anna".
        for (kind, value), token in sorted(self._by_value.items(), key=lambda kv: -len(kv[0][1])):
            if len(value) < 4:
                # Korte værdier ("Bo", "42") kun som hele ord, ellers bliver "Bord" til "[[NAME_1]]rd".
                text = re.sub(rf"(?<!\w){re.escape(value)}(?!\w)", lambda _m, t=token: t, text)
            else:
                text = text.replace(value, token)
        # 2) Mønstre for ukendte strukturerede data.
        for kind, pattern, validator in PATTERNS:
            def _sub(m: re.Match, kind=kind, validator=validator) -> str:
                if validator and not validator(m):
                    return m.group(0)
                return self._token_for(kind, m.group(0))
            text = pattern.sub(_sub, text)
        return text

    def resolve(self, obj: Any) -> Any:
        """Erstat tokens med rigtige værdier. Kun proxyen kalder dette, lige før udførelse."""
        if isinstance(obj, str):
            def _sub(m: re.Match) -> str:
                token = m.group(0)
                if token not in self._by_token:
                    raise UnknownTokenError(token)
                return self._by_token[token]
            return TOKEN_RE.sub(_sub, obj)
        if isinstance(obj, dict):
            return {k: self.resolve(v) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return type(obj)(self.resolve(v) for v in obj)
        return obj
