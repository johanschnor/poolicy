"""Kryptering af følsomme felter i databasen (AES-256-GCM).

Det, der krypteres: kundenavn, mail og betalingsmetode på ordrer, kundens besked og omfang på sager,
og alt indhold i godkendelseskøen og kvitteringerne (de rigtige værdier bag tokens). Id'er, beløb og
status forbliver læsbare, så opslag og grænser virker uden nøglen.

Nøglen står i POOLICY_DB_KEY (32 tilfældige bytes i base64), som lægges i /etc/poolicy/poolicy.env,
adskilt fra databasen og backupperne. En stjålet database eller backup kan derfor ikke læses alene.
Tidligere nøgler kan stå i POOLICY_DB_OLD_KEYS (adskilt af mellemrum), så de kan læses, indtil
`admin encrypt-db` har krypteret alt igen med den nye nøgle.

Hvert felt bindes til sin tabel og kolonne (associated data), så en værdi ikke kan flyttes til et
andet felt uden at blive opdaget. Kræver pakken cryptography (Debian/Ubuntu: python3-cryptography),
men kun når en nøgle er sat.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from typing import Mapping

PREFIX = "enc1:"

# (tabel, kolonne, primærnøgle) for de felter, der krypteres.
ENCRYPTED_COLUMNS = [
    ("orders", "customer_name", "order_id"),
    ("orders", "customer_email", "order_id"),
    ("orders", "payment_method", "order_id"),
    ("cases", "message", "case_id"),
    ("cases", "scopes", "case_id"),
    ("tickets", "args", "seq"),
    ("tickets", "plan", "seq"),
    ("tickets", "result", "seq"),
    ("executed", "receipt", "idempotency_key"),
]


class CipherError(Exception):
    pass


def new_key() -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()


def _parse_key(text: str) -> bytes:
    try:
        key = base64.urlsafe_b64decode(text.strip().encode())
    except ValueError:
        key = b""
    if len(key) != 32:
        raise CipherError("POOLICY_DB_KEY skal være 32 bytes i base64. Lav en ny med: admin gen-key")
    return key


def _kid(key: bytes) -> str:
    return hashlib.sha256(b"poolicy-key-id:" + key).hexdigest()[:8]


class FieldCipher:
    """Uden nøgle sendes værdier uændret igennem, men krypterede værdier kan ikke læses (fejl, ikke tavshed)."""

    def __init__(self, key: bytes | None = None, old_keys: list[bytes] | tuple = ()):
        self._aead: dict[str, object] = {}
        self.kid: str | None = None
        if key is None:
            if old_keys:
                raise CipherError("POOLICY_DB_OLD_KEYS er sat, men POOLICY_DB_KEY mangler.")
            return
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            raise CipherError("Kryptering kræver pakken cryptography. Debian/Ubuntu: "
                              "sudo apt install python3-cryptography") from None
        self.kid = _kid(key)
        for k in [key, *old_keys]:
            self._aead.setdefault(_kid(k), AESGCM(k))

    @property
    def enabled(self) -> bool:
        return self.kid is not None

    def enc(self, value: str, aad: str) -> str:
        if self.kid is None:
            return value
        nonce = os.urandom(12)
        ct = self._aead[self.kid].encrypt(nonce, value.encode("utf-8"), aad.encode())  # type: ignore[attr-defined]
        return f"{PREFIX}{self.kid}:" + base64.urlsafe_b64encode(nonce + ct).decode()

    def dec(self, value: str, aad: str) -> str:
        if not isinstance(value, str) or not value.startswith(PREFIX):
            return value                    # ikke krypteret endnu (fra før kryptering blev slået til)
        if self.kid is None:
            raise CipherError("Databasen er krypteret, men POOLICY_DB_KEY mangler i miljøet.")
        kid, _, data = value[len(PREFIX):].partition(":")
        aead = self._aead.get(kid)
        if aead is None:
            raise CipherError(f"Ukendt nøgle ({kid}). Læg den gamle nøgle i POOLICY_DB_OLD_KEYS.")
        raw = base64.urlsafe_b64decode(data.encode())
        try:
            return aead.decrypt(raw[:12], raw[12:], aad.encode()).decode("utf-8")  # type: ignore[attr-defined]
        except Exception:
            raise CipherError(f"Et krypteret felt ({aad}) er ændret eller hører ikke til her.") from None

    def needs_rewrite(self, value: str) -> bool:
        """Sand, hvis værdien er ukrypteret eller krypteret med en gammel nøgle."""
        if not isinstance(value, str) or not self.enabled:
            return False
        return not value.startswith(f"{PREFIX}{self.kid}:")


def from_env(env: Mapping[str, str] = os.environ) -> FieldCipher:
    key = env.get("POOLICY_DB_KEY", "").strip()
    old = [_parse_key(k) for k in env.get("POOLICY_DB_OLD_KEYS", "").split()]
    return FieldCipher(_parse_key(key) if key else None, old)


def rewrite_all(db, cipher: FieldCipher) -> int:
    """Kryptér alle følsomme felter med den aktuelle nøgle. Returnerer antal ændrede felter."""
    if not cipher.enabled:
        raise CipherError("POOLICY_DB_KEY mangler.")
    changed = 0
    db.execute("BEGIN IMMEDIATE")
    try:
        for table, col, pk in ENCRYPTED_COLUMNS:
            aad = f"{table}.{col}"
            for row in db.execute(f"SELECT {pk} AS pk, {col} AS v FROM {table}").fetchall():
                if cipher.needs_rewrite(row["v"]):
                    db.execute(f"UPDATE {table} SET {col}=? WHERE {pk}=?",
                               (cipher.enc(cipher.dec(row["v"], aad), aad), row["pk"]))
                    changed += 1
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise
    # Fjern de gamle ukrypterede sider fra filen og WAL-loggen.
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.execute("VACUUM")
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return changed


def check_startup(db, cipher: FieldCipher) -> None:
    """Stop med det samme, hvis databasen er krypteret, men nøglen mangler, i stedet for at fejle midt i en sag."""
    if cipher.enabled:
        return
    for table, col, _ in ENCRYPTED_COLUMNS:
        if db.execute(f"SELECT 1 FROM {table} WHERE {col} LIKE ? LIMIT 1", (PREFIX + "%",)).fetchone():
            raise CipherError("Databasen er krypteret, men POOLICY_DB_KEY mangler i miljøet.")


def status(db, cipher: FieldCipher) -> dict[str, int]:
    """Antal felter, der er ukrypterede og krypterede med en gammel nøgle."""
    plain = old = 0
    for table, col, _ in ENCRYPTED_COLUMNS:
        for (v,) in db.execute(f"SELECT {col} FROM {table}"):
            if not isinstance(v, str) or v in ("", "{}", "[]"):
                continue
            if not v.startswith(PREFIX):
                plain += 1
            elif cipher.enabled and not v.startswith(f"{PREFIX}{cipher.kid}:"):
                old += 1
    return {"plain": plain, "old_key": old}
