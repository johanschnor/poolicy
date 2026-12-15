"""Encryption of sensitive fields in the database (AES-256-GCM).

What is encrypted: customer name, email and payment method on orders, the customer's message and scopes on cases,
and all content in the approval queue and receipts (the real values behind tokens). IDs, amounts and
status stay readable, so lookups and limits work without the key.

The key is in POOLICY_DB_KEY (32 random bytes in base64), which goes in /etc/poolicy/poolicy.env,
apart from the database and the backups. A stolen database or backup therefore cannot be read on its own.
Earlier keys can be in POOLICY_DB_OLD_KEYS (separated by spaces), so they can be read until
`admin encrypt-db` has encrypted everything again with the new key.

Every field is bound to its table and column (associated data), so a value cannot be moved to
another field without being detected. Needs the cryptography package (Debian/Ubuntu: python3-cryptography),
but only when a key is set.
"""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from typing import Mapping

PREFIX = "enc1:"

# (table, column, primary key) for the fields that are encrypted.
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
        raise CipherError("POOLICY_DB_KEY must be 32 bytes in base64. Make a new one with: admin gen-key")
    return key


def _kid(key: bytes) -> str:
    return hashlib.sha256(b"poolicy-key-id:" + key).hexdigest()[:8]


class FieldCipher:
    """Without a key values pass through unchanged, but encrypted values cannot be read (an error, not silence)."""

    def __init__(self, key: bytes | None = None, old_keys: list[bytes] | tuple = ()):
        self._aead: dict[str, object] = {}
        self.kid: str | None = None
        if key is None:
            if old_keys:
                raise CipherError("POOLICY_DB_OLD_KEYS is set, but POOLICY_DB_KEY is missing.")
            return
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            raise CipherError("Encryption needs the cryptography package. Debian/Ubuntu: "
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
            return value                    # not encrypted yet (from before encryption was turned on)
        if self.kid is None:
            raise CipherError("The database is encrypted, but POOLICY_DB_KEY is missing from the environment.")
        kid, _, data = value[len(PREFIX):].partition(":")
        aead = self._aead.get(kid)
        if aead is None:
            raise CipherError(f"Unknown key ({kid}). Put the old key in POOLICY_DB_OLD_KEYS.")
        raw = base64.urlsafe_b64decode(data.encode())
        try:
            return aead.decrypt(raw[:12], raw[12:], aad.encode()).decode("utf-8")  # type: ignore[attr-defined]
        except Exception:
            raise CipherError(f"An encrypted field ({aad}) has been changed or does not belong here.") from None

    def needs_rewrite(self, value: str) -> bool:
        """True if the value is unencrypted or encrypted with an old key."""
        if not isinstance(value, str) or not self.enabled:
            return False
        return not value.startswith(f"{PREFIX}{self.kid}:")


def from_env(env: Mapping[str, str] = os.environ) -> FieldCipher:
    key = env.get("POOLICY_DB_KEY", "").strip()
    old = [_parse_key(k) for k in env.get("POOLICY_DB_OLD_KEYS", "").split()]
    return FieldCipher(_parse_key(key) if key else None, old)


def rewrite_all(db, cipher: FieldCipher) -> int:
    """Encrypt every sensitive field with the current key. Returns the number of changed fields."""
    if not cipher.enabled:
        raise CipherError("POOLICY_DB_KEY is missing.")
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
    # Remove the old unencrypted pages from the file and the WAL log.
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    db.execute("VACUUM")
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    return changed


def check_startup(db, cipher: FieldCipher) -> None:
    """Stop right away if the database is encrypted but the key is missing, instead of failing in the middle of a case."""
    if cipher.enabled:
        return
    for table, col, _ in ENCRYPTED_COLUMNS:
        if db.execute(f"SELECT 1 FROM {table} WHERE {col} LIKE ? LIMIT 1", (PREFIX + "%",)).fetchone():
            raise CipherError("The database is encrypted, but POOLICY_DB_KEY is missing from the environment.")


def status(db, cipher: FieldCipher) -> dict[str, int]:
    """Number of fields that are unencrypted and encrypted with an old key."""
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
